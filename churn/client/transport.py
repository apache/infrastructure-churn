"""Getting packets to the server, and surviving the times when that does not work.

Packets wait in memory in two queues. "Live" packets (the one every few seconds) always
go first; "bulk" packets (the backfill and any catching up) fill the gaps. When the
server cannot be reached, everything waiting is written to the spool directory so it
survives a restart, and it is replayed oldest first once the server answers again.
"""

from __future__ import annotations

import collections
import logging
import os
import platform
import threading
import time

import requests

from .. import __version__, wire

log = logging.getLogger("churn.client.transport")

APPROVED = "approved"


class Spool:
    """A directory of packets that could not be delivered yet, one file each."""

    def __init__(self, directory: str, max_bytes: int, max_age: float):
        self.directory = directory
        self.max_bytes = max_bytes
        self.max_age = max_age
        os.makedirs(directory, exist_ok=True)
        self._counter = 0

    def _files(self) -> list[str]:
        try:
            return sorted(n for n in os.listdir(self.directory) if n.endswith(".pkt"))
        except OSError:
            return []

    def put(self, body: bytes) -> None:
        self._counter += 1
        name = f"{time.time_ns():020d}-{self._counter:06d}.pkt"
        tmp = os.path.join(self.directory, name + ".tmp")
        try:
            with open(tmp, "wb") as handle:
                handle.write(body)
            os.replace(tmp, os.path.join(self.directory, name))
        except OSError as exc:
            log.warning("could not spool a packet: %s", exc)

    def oldest(self) -> str | None:
        files = self._files()
        return os.path.join(self.directory, files[0]) if files else None

    def __len__(self) -> int:
        return len(self._files())

    def prune(self) -> int:
        """Drops packets that are too old, then the oldest ones while over the size cap."""
        dropped = 0
        entries = []
        now = time.time()
        for name in self._files():
            path = os.path.join(self.directory, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if now - st.st_mtime > self.max_age:
                self._remove(path)
                dropped += 1
            else:
                entries.append((path, st.st_size))
        total = sum(size for _, size in entries)
        while entries and total > self.max_bytes:
            path, size = entries.pop(0)
            self._remove(path)
            total -= size
            dropped += 1
        if dropped:
            log.warning("dropped %d spooled packets (too old, or the spool is full)", dropped)
        return dropped

    @staticmethod
    def _remove(path: str) -> None:
        try:
            os.unlink(path)
        except OSError:
            pass


class Sender(threading.Thread):
    """Owns the connection to the server. Everything that is sent goes through here."""

    def __init__(self, cfg, key, last_seq: int = 0):
        super().__init__(name="churn-sender", daemon=True)
        self.cfg = cfg
        self.key = key
        self.client_id = wire.client_id(key)
        self.base = cfg.server.url
        self.timeout = float(cfg.server.timeout)
        self.session = requests.Session()
        self.session.verify = cfg.server.verify_tls
        self.session.headers["User-Agent"] = f"churn-client/{__version__}"
        self.spool = Spool(
            os.path.join(cfg.data_dir, "spool"),
            int(cfg.spool.max_mb) << 20,
            float(cfg.spool.max_age_hours) * 3600,
        )
        self.live: collections.deque[bytes] = collections.deque()
        self.bulk: collections.deque[bytes] = collections.deque()
        self.wake = threading.Event()
        self.stopping = threading.Event()
        self.status = "unknown"         # what the server last said about us
        self.last_seq = last_seq
        self.sent = 0
        self.failed = 0
        self.last_error = ""
        self.online = True

    # -- low level -----------------------------------------------------------------

    def _next_seq(self) -> int:
        self.last_seq = max(self.last_seq + 1, int(time.time() * 1000))
        return self.last_seq

    def _post(self, path: str, body: bytes, seq: int) -> requests.Response:
        headers = {
            wire.HEADER_CLIENT: self.client_id,
            wire.HEADER_SEQ: str(seq),
            wire.HEADER_SIGNATURE: wire.sign(self.key, path, seq, body),
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
        }
        return self.session.post(self.base + path, data=body, headers=headers, timeout=self.timeout)

    def register(self) -> dict:
        """Tells the server who we are. Returns its answer, or {"status": "unreachable"}."""
        uname = platform.uname()
        body = wire.pack({
            "v": wire.PROTOCOL,
            "name": self.cfg.name,
            "public_key": wire.public_pem(self.key),
            "version": __version__,
            "os": f"{uname.system} {uname.release}",
            "interval": int(self.cfg.interval),
        })
        try:
            response = self._post(wire.PATH_REGISTER, body, self._next_seq())
            answer = response.json() if response.content else {}
            if not isinstance(answer, dict) or "status" not in answer:
                answer = {"status": "error", "detail": f"HTTP {response.status_code}"}
        except (requests.RequestException, ValueError) as exc:
            self.last_error = str(exc)
            return {"status": "unreachable", "detail": str(exc)}
        self.status = answer["status"]
        return answer

    # -- queueing ------------------------------------------------------------------

    def submit(self, packet: dict, bulk: bool = False) -> None:
        body = wire.pack(packet)
        (self.bulk if bulk else self.live).append(body)
        self.wake.set()

    def backlog(self) -> int:
        return len(self.live) + len(self.bulk)

    def spool_everything(self) -> None:
        """Moves whatever is waiting in memory to disk."""
        for queue in (self.live, self.bulk):
            while queue:
                self.spool.put(queue.popleft())

    # -- sending -------------------------------------------------------------------

    def _deliver(self, body: bytes) -> str:
        """Sends one packet. Returns "ok", "drop" (never retry), "retry" or "rejected"."""
        try:
            response = self._post(wire.PATH_DATA, body, self._next_seq())
        except requests.RequestException as exc:
            self.last_error = str(exc)
            return "retry"
        code = response.status_code
        if code in (200, 202):
            self.status = APPROVED
            return "ok"
        if code == 409:
            return "ok"         # the server already has this one
        if code == 403:
            try:
                self.status = response.json().get("status", "pending")
            except ValueError:
                self.status = "pending"
            return "rejected"
        if code in (400, 413, 422):
            self.last_error = f"server refused a packet: HTTP {code} {response.text[:200]}"
            log.warning(self.last_error)
            return "drop"
        self.last_error = f"HTTP {code}"
        return "retry"

    def run(self) -> None:
        delay = 1.0
        last_prune = 0.0
        while not self.stopping.is_set():
            if self.status != APPROVED:
                # Not allowed to send. The main loop is re-registering; anything still
                # queued describes a time the server does not want from us.
                self.live.clear()
                self.wake.wait(1.0)
                self.wake.clear()
                continue
            if time.monotonic() - last_prune > 300:
                self.spool.prune()
                last_prune = time.monotonic()
            spooled = None
            if self.live:
                body = self.live[0]
                source = self.live
            else:
                spooled = self.spool.oldest()
                if spooled:
                    try:
                        with open(spooled, "rb") as handle:
                            body = handle.read()
                    except OSError:
                        Spool._remove(spooled)
                        continue
                    source = None
                elif self.bulk:
                    body = self.bulk[0]
                    source = self.bulk
                else:
                    self.wake.wait(1.0)
                    self.wake.clear()
                    continue
            outcome = self._deliver(body)
            if outcome in ("ok", "drop"):
                if source is not None:
                    source.popleft()
                elif spooled:
                    Spool._remove(spooled)
                if outcome == "ok":
                    self.sent += 1
                    if not self.online:
                        log.info("server is reachable again; %d packets waiting", self.backlog() + len(self.spool))
                    self.online = True
                delay = 1.0
                continue
            if outcome == "rejected":
                log.warning("the server no longer accepts our data (status: %s)", self.status)
                continue
            # The server could not be reached. Put what we hold on disk and back off.
            self.failed += 1
            if self.online:
                log.warning("cannot reach the server (%s); spooling packets until it is back", self.last_error)
            self.online = False
            self.spool_everything()
            self.stopping.wait(delay)
            delay = min(60.0, delay * 2)

    def stop(self) -> None:
        self.stopping.set()
        self.wake.set()
