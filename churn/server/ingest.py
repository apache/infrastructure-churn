"""Everything that happens to a packet after the web server has accepted it.

The web server's event loop does as little as it can: it reads the request, checks
in memory that the client is approved, drops the raw bytes on a queue and answers.
The worker threads here do the rest: verify the signature, refuse replays, unpack,
look up networks, classify user agents and write to the client's database.

A client always lands on the same worker (chosen from its id), so its packets are
handled in order and its database has exactly one writer. Housekeeping for a client
(flushing tallies, trimming, pruning, abuse detection) runs on that same worker
between packets, for the same reason.
"""

from __future__ import annotations

import collections
import logging
import os
import queue
import threading
import time

import requests

from .. import wire
from . import detect, registry as reg, store as st, useragents

log = logging.getLogger("churn.server.ingest")

_STOP = object()


class LiveState:
    """The latest news from each client, kept in memory for the overview page."""

    RECENT = 180            # packets of history for the little trend lines (15 minutes at 5 s)

    def __init__(self):
        self.clients: dict[str, dict] = {}

    def _entry(self, client_id: str) -> dict:
        entry = self.clients.get(client_id)
        if entry is None:
            entry = self.clients[client_id] = {
                "last": None, "last_seen": 0, "recent": collections.deque(maxlen=self.RECENT),
                "packets": 0, "rejected": 0, "reject_reason": "", "late_packets": 0,
            }
        return entry

    def update(self, client_id: str, summary: dict, now: float) -> None:
        entry = self._entry(client_id)
        entry["packets"] += 1
        entry["last_seen"] = int(now)
        if summary.get("kind") != "live":
            entry["late_packets"] += 1
            return
        entry["last"] = summary
        span = max(1, summary.get("span", 5))
        entry["recent"].append((summary["t"], round(summary["r"] / span, 2), round(summary.get("cpu", 0.0), 1)))

    def reject(self, client_id: str, reason: str) -> None:
        entry = self._entry(client_id)
        entry["rejected"] += 1
        # Say so in the log as well, but not once per packet: a client with a wrong
        # clock would otherwise write a line every five seconds for as long as it runs.
        if reason != entry["reject_reason"] or entry["rejected"] % 500 == 0:
            log.warning("refused a packet from client %s: %s (%d refused so far)",
                        wire.fingerprint(client_id), reason, entry["rejected"])
        entry["reject_reason"] = reason

    def forget(self, client_id: str) -> None:
        self.clients.pop(client_id, None)

    def snapshot(self, client_id: str) -> dict:
        entry = self.clients.get(client_id)
        if entry is None:
            return {"last": None, "last_seen": 0, "recent": [], "packets": 0, "rejected": 0,
                    "reject_reason": "", "late_packets": 0}
        out = dict(entry)
        out["recent"] = list(entry["recent"])
        return out


class Notifier(threading.Thread):
    """Posts new findings to the webhook, never more often than the configured gap."""

    def __init__(self, cfg):
        super().__init__(name="churn-webhook", daemon=True)
        self.url = str(cfg.webhook.url or "")
        self.gap = float(cfg.webhook.min_interval_seconds)
        self.timeout = float(cfg.webhook.timeout)
        self.public_url = cfg.public_url
        self.pending: queue.Queue = queue.Queue(maxsize=1000)
        self.stopping = threading.Event()
        self.sent = 0
        self.failed = 0

    def notify(self, client_name: str, findings: list[dict]) -> None:
        if not self.url:
            return
        for finding in findings:
            try:
                self.pending.put_nowait((client_name, finding))
            except queue.Full:
                return

    def run(self) -> None:
        if not self.url:
            return
        while not self.stopping.is_set():
            try:
                batch = [self.pending.get(timeout=1.0)]
            except queue.Empty:
                continue
            while len(batch) < 20:
                try:
                    batch.append(self.pending.get_nowait())
                except queue.Empty:
                    break
            lines = [detect.describe(finding, name) for name, finding in batch]
            payload = {
                # "text" is what Slack-compatible receivers display. The rest is for
                # anything that wants to act on the finding itself.
                "text": "Churn findings:\n" + "\n".join(lines) + f"\n{self.public_url}/#findings",
                "findings": [dict(finding, client=name) for name, finding in batch],
            }
            try:
                response = requests.post(self.url, json=payload, timeout=self.timeout)
                response.raise_for_status()
                self.sent += len(batch)
            except requests.RequestException as exc:
                self.failed += len(batch)
                log.warning("webhook delivery failed: %s", type(exc).__name__)
            self.stopping.wait(self.gap)

    def stop(self) -> None:
        self.stopping.set()


class IngestPool:
    def __init__(self, cfg, registry: reg.Registry, ipdata, live: LiveState, notifier: Notifier):
        self.cfg = cfg
        self.registry = registry
        self.ipdata = ipdata
        self.live = live
        self.notifier = notifier
        self.directory = os.path.join(cfg.data_dir, "clients")
        os.makedirs(self.directory, exist_ok=True)
        self.workers = max(1, int(cfg.ingest.workers))
        per_worker = max(100, int(cfg.ingest.queue_size) // self.workers)
        self.queues: list[queue.Queue] = [queue.Queue(maxsize=per_worker) for _ in range(self.workers)]
        self.stores: list[dict[str, st.ClientStore]] = [{} for _ in range(self.workers)]
        self.threads: list[threading.Thread] = []
        self.max_unpacked = int(cfg.ingest.max_unpacked_mb) << 20
        self.max_skew_ms = int(float(cfg.ingest.max_clock_skew) * 1000)
        self.accepted = 0
        self.dropped_full = 0

    def db_path(self, client_id: str) -> str:
        return os.path.join(self.directory, f"{client_id}.sqlite")

    def _shard(self, client_id: str) -> int:
        return int(client_id[:8], 16) % self.workers

    # -- called from the web server's loop -----------------------------------------

    def submit(self, client_id: str, seq: int, signature: str, body: bytes) -> bool:
        """Queues a packet. False means the workers cannot keep up and it was dropped."""
        try:
            self.queues[self._shard(client_id)].put_nowait(("data", client_id, seq, signature, body))
            self.accepted += 1
            return True
        except queue.Full:
            self.dropped_full += 1
            return False

    def forget(self, client_id: str, purge: bool) -> None:
        """Closes a client's database and, if asked, deletes it. Runs on its worker."""
        self.queues[self._shard(client_id)].put(("forget", client_id, purge))

    def depth(self) -> int:
        return sum(q.qsize() for q in self.queues)

    # -- worker threads ------------------------------------------------------------

    def start(self) -> None:
        for index in range(self.workers):
            thread = threading.Thread(target=self._run, args=(index,), name=f"churn-ingest-{index}", daemon=True)
            thread.start()
            self.threads.append(thread)

    def stop(self) -> None:
        for q in self.queues:
            q.put(_STOP)
        for thread in self.threads:
            thread.join(timeout=30)

    def _store(self, index: int, client_id: str, classifier) -> st.ClientStore:
        store = self.stores[index].get(client_id)
        if store is None:
            store = st.ClientStore(self.db_path(client_id), self.cfg, self.ipdata, classifier)
            self.stores[index][client_id] = store
        return store

    def _run(self, index: int) -> None:
        tasks = self.queues[index]
        stores = self.stores[index]
        classifier = useragents.UAClassifier()
        last_sweep = time.monotonic()
        while True:
            try:
                task = tasks.get(timeout=1.0)
            except queue.Empty:
                task = None
            if task is _STOP:
                for store in stores.values():
                    store.close()
                stores.clear()
                return
            if task is not None:
                try:
                    if task[0] == "data":
                        self._handle(index, classifier, *task[1:])
                    elif task[0] == "forget":
                        self._forget(index, task[1], task[2])
                except Exception:
                    log.exception("ingest worker %d: task failed", index)
            if time.monotonic() - last_sweep >= 2.0:
                last_sweep = time.monotonic()
                classifier.tick()
                self._sweep(stores)

    def _handle(self, index: int, classifier, client_id: str, seq: int, signature: str, body: bytes) -> None:
        record = self.registry.get(client_id)
        if record is None or record["status"] != reg.APPROVED:
            return
        now = time.time()
        key = self.registry.public_key(client_id)
        if key is None or not wire.verify(key, wire.PATH_DATA, seq, body, signature):
            self.live.reject(client_id, "bad signature")
            return
        if abs(now * 1000 - seq) > self.max_skew_ms:
            self.live.reject(client_id, "send time too far from the server's clock")
            return
        store = self._store(index, client_id, classifier)
        if seq <= store.last_seq:
            return                  # a retry of something we already have
        try:
            packet = wire.unpack(body, self.max_unpacked)
            summary = store.ingest(packet, seq, now)
        except (st.PacketError, ValueError) as exc:
            store.rejected += 1
            self.live.reject(client_id, str(exc)[:200])
            return
        self.live.update(client_id, summary, now)
        fields = {}
        version = packet.get("version")
        if isinstance(version, str) and version != record.get("version"):
            fields["version"] = version[:40]
        self.registry.touch(client_id, int(now), **fields)

    def _forget(self, index: int, client_id: str, purge: bool) -> None:
        store = self.stores[index].pop(client_id, None)
        if store is not None:
            store.close()
        self.live.forget(client_id)
        if purge:
            base = self.db_path(client_id)
            for suffix in ("", "-wal", "-shm"):
                try:
                    os.unlink(base + suffix)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    log.warning("could not delete %s: %s", base + suffix, exc)

    def _sweep(self, stores: dict[str, st.ClientStore]) -> None:
        """Housekeeping for every store this worker owns that is due for it."""
        now = time.time()
        detection = self.cfg.detection
        for client_id, store in list(stores.items()):
            try:
                if store.flush_due():
                    store.flush()
                    store.maintain(now)
                if detection.enabled and now - store.last_detect >= float(detection.interval):
                    store.last_detect = now
                    record = self.registry.get(client_id)
                    if record is not None and record["status"] == reg.APPROVED:
                        store.flush()
                        new = detect.evaluate(store, self.cfg, self.ipdata, now)
                        if new:
                            self.notifier.notify(reg.display_name(record), new)
            except Exception:
                log.exception("housekeeping failed for client %s", wire.fingerprint(client_id))
