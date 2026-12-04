"""The Churn client: watch this machine, tell the server.

Start-up goes like this. The client loads (or, the first time, creates) its key, then
asks the server to register it. Until an admin approves the request nothing is read
and nothing is sent; the client just asks again every so often. Once approved it
follows the Apache logs, samples the system, and sends a packet every few seconds.

Four threads do the work, so that a slow disk or a slow network never holds up the
others:

    tailer   reads new log lines and counts them
    packer   (the main thread) cuts a packet every interval
    sender   delivers packets, spooling them to disk when the server is away
    backfill reads what was already in today's log files, once, after approval
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time

from .. import __version__, config, wire
from . import sysstats, tailer, tally, transport

log = logging.getLogger("churn.client")

STATE_FILE = "client-state.json"
KEY_FILE = "client.key"
STATE_SAVE_SECONDS = 15


class Client:
    def __init__(self, cfg):
        self.cfg = cfg
        self.stop = threading.Event()
        os.makedirs(cfg.data_dir, exist_ok=True)
        self.state_path = os.path.join(cfg.data_dir, STATE_FILE)
        self.state = self._load_state()
        self.key, created = wire.load_or_create_key(os.path.join(cfg.data_dir, KEY_FILE))
        self.client_id = wire.client_id(self.key)
        if created:
            log.info("generated a new client key in %s", os.path.join(cfg.data_dir, KEY_FILE))
        log.info("client id %s (fingerprint %s), reporting as %r",
                 self.client_id, wire.fingerprint(self.client_id), cfg.name)
        self.sender = transport.Sender(cfg, self.key, int(self.state.get("last_seq", 0)))
        self.aggregator = tally.Aggregator(cfg)
        self.watcher: tailer.LogWatcher | None = None
        self.sampler = sysstats.SystemSampler(cfg)
        self.tail_thread: threading.Thread | None = None
        self.backfill_thread: threading.Thread | None = None
        self.backfilling = False
        self._late_touched = 0.0

    # -- state ---------------------------------------------------------------------

    def _load_state(self) -> dict:
        try:
            with open(self.state_path, encoding="utf-8") as handle:
                state = json.load(handle)
            return state if isinstance(state, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self) -> None:
        state = {
            "positions": self.watcher.positions() if self.watcher else self.state.get("positions", {}),
            "last_seq": self.sender.last_seq,
            "saved": int(time.time()),
        }
        tmp = self.state_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(state, handle)
            os.replace(tmp, self.state_path)
        except OSError as exc:
            log.warning("could not save %s: %s", self.state_path, exc)

    # -- registration --------------------------------------------------------------

    def wait_for_approval(self) -> dict | None:
        """Registers until the server says yes. Returns its answer, or None if stopping."""
        last = None
        while not self.stop.is_set():
            answer = self.sender.register()
            status = answer.get("status")
            if status == transport.APPROVED:
                log.info("the server has approved this client")
                return answer
            if status != last:
                if status == "pending":
                    log.info("waiting for an admin to approve this client at %s "
                             "(Pending approvals; fingerprint %s)",
                             self.cfg.server.url, wire.fingerprint(self.client_id))
                elif status in ("denied", "suspended"):
                    log.warning("the server has %s this client; asking again every %ds in case that changes",
                                status, int(self.cfg.register_retry_seconds))
                else:
                    log.warning("could not register with %s: %s", self.cfg.server.url,
                                answer.get("detail", status))
                last = status
            self.stop.wait(float(self.cfg.register_retry_seconds))
        return None

    # -- threads -------------------------------------------------------------------

    def _tail_loop(self) -> None:
        last_save = time.monotonic()
        poll = float(self.cfg.logs.poll_interval)
        watcher = self.watcher
        if watcher is None:
            return
        while not self.stop.is_set():
            started = time.monotonic()
            try:
                watcher.poll()
            except Exception:
                log.exception("log reader error")
            if started - last_save >= STATE_SAVE_SECONDS:
                self._save_state()
                last_save = started
            # When a file had more to give than one poll may read, come straight back.
            self.stop.wait(0.05 if watcher.behind else max(0.05, poll - (time.monotonic() - started)))

    def _sink(self, path: str, lines: list[bytes]) -> None:
        self.aggregator.ingest(path, lines)

    def _backfill(self, ranges: dict[str, int]) -> None:
        """Reads what was in the log files before we started following them."""
        self.backfilling = True
        total = sum(ranges.values())
        done = 0
        log.info("backfill: reading %d files, %.1f MiB", len(ranges), total / 1048576)
        try:
            watcher = self.watcher
            for path, end in sorted(ranges.items()):
                if end <= 0:
                    continue
                if self.stop.is_set() or watcher is None:
                    break
                handle = watcher.open_for_backfill(path)
                if handle is None:
                    log.warning("backfill: %s was rotated away before it could be read; skipping it", path)
                    continue
                with handle:
                    remaining = end
                    buffer = b""
                    while remaining > 0 and not self.stop.is_set():
                        data = handle.read(min(tailer.CHUNK, remaining))
                        if not data:
                            break
                        remaining -= len(data)
                        done += len(data)
                        lines = (buffer + data).split(b"\n")
                        buffer = lines.pop()
                        self.aggregator.ingest(path, lines, force_late=True)
                        self._late_touched = time.monotonic()
                        # Stay out of the way: never let more than a few hundred packets
                        # pile up, and leave the CPU alone between chunks.
                        while self.sender.backlog() > 200 and not self.stop.is_set():
                            self.stop.wait(0.5)
                        self.stop.wait(0.02)
                    if buffer and remaining <= 0:
                        self.aggregator.ingest(path, [buffer], force_late=True)
            log.info("backfill: finished, %.1f MiB read", done / 1048576)
        except Exception:
            log.exception("backfill failed")
        finally:
            self.backfilling = False

    def _submit_late(self, everything: bool) -> None:
        for late in self.aggregator.take_late(everything):
            if not late.is_empty():
                self.sender.submit(late.to_packet(self.cfg.name, self.cfg.limits), bulk=True)

    def run(self) -> int:
        answer = self.wait_for_approval()
        if answer is None:
            return 0
        self.watcher = tailer.LogWatcher(self.cfg, self._sink, self.state.get("positions"))
        self.watcher.scan()
        if not self.watcher.current:
            log.warning("no log files found yet in %s (pattern %s); system statistics are still sent",
                        ", ".join(self.cfg.logs.directories), self.cfg.logs.pattern)
        self.sender.start()
        self.tail_thread = threading.Thread(target=self._tail_loop, name="churn-tailer", daemon=True)
        self.tail_thread.start()
        if self.cfg.backfill and answer.get("backfill") and self.watcher.backfill_ranges:
            self.backfill_thread = threading.Thread(
                target=self._backfill, args=(dict(self.watcher.backfill_ranges),),
                name="churn-backfill", daemon=True)
            self.backfill_thread.start()

        interval = int(self.cfg.interval)
        next_register = 0.0
        while not self.stop.is_set():
            now = time.time()
            boundary = (int(now) // interval + 1) * interval
            if self.stop.wait(max(0.0, boundary - now)):
                break
            live = self.aggregator.take_live(boundary - interval)
            system = self.sampler.sample()
            if self.sender.status != transport.APPROVED:
                # Approval was withdrawn. Keep reading (so positions stay current) but
                # send nothing, and ask now and then whether that has changed.
                self.aggregator.take_late(everything=True)
                if time.monotonic() >= next_register:
                    status = self.sender.register().get("status")
                    if status == transport.APPROVED:
                        log.info("the server accepts our data again")
                    next_register = time.monotonic() + float(self.cfg.register_retry_seconds)
                continue
            extra = dict(self.watcher.status())
            extra["bad_lines"] = self.aggregator.bad_lines
            extra["spooled"] = len(self.sender.spool)
            extra["backfilling"] = self.backfilling
            self.sender.submit(live.to_packet(self.cfg.name, self.cfg.limits, system, extra))
            # Older entries: hand over finished minutes as they pile up, and all of
            # them once nothing has been added for a little while.
            quiet = time.monotonic() - self._late_touched > 10 and not self.watcher.behind
            self._submit_late(everything=quiet and not self.backfilling)
        return 0

    def shutdown(self) -> None:
        log.info("stopping")
        self.stop.set()
        # Let the readers finish the line they are on before the last tally is taken.
        # Otherwise a line could be counted after that tally and before the positions
        # are saved, and would be neither sent now nor read again later.
        for thread in (self.tail_thread, self.backfill_thread):
            if thread is not None and thread.is_alive():
                thread.join(timeout=10)
        if self.watcher is not None:
            if self.sender.status == transport.APPROVED:
                last = self.aggregator.take_live(int(time.time()) // int(self.cfg.interval) * int(self.cfg.interval))
                if not last.is_empty():
                    self.sender.submit(last.to_packet(self.cfg.name, self.cfg.limits))
                self._submit_late(everything=True)
            # Keep the positions: once the watcher is closed it no longer knows them,
            # and the state is saved once more below, after the sender has stopped.
            self.state["positions"] = self.watcher.positions()
            self.watcher.close()
            self.watcher = None
        self.sender.stop()
        if self.sender.is_alive():
            self.sender.join(timeout=5)
        # Whatever could not be delivered in time waits on disk for the next start.
        self.sender.spool_everything()
        self._save_state()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="churn-client", description="Churn client: Apache log and system watcher.")
    parser.add_argument("--config", "-c", default=os.environ.get("CHURN_CONFIG", "/opt/churn/churn.yaml"),
                        help="path to the client's YAML configuration (default: %(default)s)")
    parser.add_argument("--show-id", action="store_true",
                        help="print this client's id and fingerprint (creating the key if needed), then exit")
    parser.add_argument("--version", action="version", version=f"churn-client {__version__}")
    args = parser.parse_args(argv)

    try:
        cfg = config.load_client(args.config)
    except (OSError, ValueError) as exc:
        print(f"churn-client: {exc}", file=sys.stderr)
        return 2
    config.setup_logging(cfg.log_level)

    if args.show_id:
        key, _ = wire.load_or_create_key(os.path.join(cfg.data_dir, KEY_FILE))
        cid = wire.client_id(key)
        print(f"client id:   {cid}\nfingerprint: {wire.fingerprint(cid)}\nname:        {cfg.name}")
        return 0

    client = Client(cfg)

    def on_signal(signum, _frame):
        log.info("received %s", signal.Signals(signum).name)
        client.stop.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        return client.run()
    finally:
        client.shutdown()


if __name__ == "__main__":
    sys.exit(main())
