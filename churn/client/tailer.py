"""Follows every Apache log file in the configured directories.

Apache writes one JSON object per line and logrotate swaps the files once a day. Two
rotation styles exist in the wild and both are handled:

  * rename and create (the usual one): `access.log` becomes `access.log.1` and a new,
    empty `access.log` appears. The path now points at a different inode. Apache keeps
    writing to the old file until its graceful restart completes, so the old file is
    kept open and read for a while longer ("draining") before it is let go.
  * copytruncate: the same inode suddenly becomes shorter than our read position. We
    start again from the top.

The watcher does no parsing. It hands complete lines to a callback and remembers how
far it got in each file, so a restarted client carries on where it stopped.
"""

from __future__ import annotations

import fnmatch
import logging
import os
import time
from collections.abc import Callable, Iterable

log = logging.getLogger("churn.client.tailer")

CHUNK = 1 << 20


class Handle:
    """One open file and how far into it we have read."""

    __slots__ = ("path", "fh", "ino", "dev", "pos", "buf", "until", "skipping")

    def __init__(self, path: str, fh, ino: int, dev: int, pos: int = 0):
        self.path = path
        self.fh = fh
        self.ino = ino
        self.dev = dev
        self.pos = pos          # bytes consumed from the file, including `buf`
        self.buf = b""          # an incomplete last line, waiting for its newline
        self.until = 0.0        # for a rotated file: when to stop draining it
        self.skipping = False   # inside an overlong line whose start was thrown away

    @property
    def committed(self) -> int:
        """Position of the first byte that has not been handed on as a full line."""
        return self.pos - len(self.buf)

    def close(self) -> None:
        try:
            self.fh.close()
        except OSError:
            pass


def _open(path: str, pos: int = 0) -> Handle:
    fh = open(path, "rb")  # noqa: SIM115 - kept open for the life of the handle
    st = os.fstat(fh.fileno())
    if pos:
        fh.seek(pos)
    return Handle(path, fh, st.st_ino, st.st_dev, pos)


class LogWatcher:
    """Finds log files, follows them, and reports complete lines.

    sink(path, lines) is called with a list of raw lines (bytes, no newline).
    """

    def __init__(self, cfg, sink: Callable[[str, list[bytes]], None], saved: dict | None = None):
        self.directories = [str(d) for d in cfg.logs.directories]
        self.pattern = cfg.logs.pattern
        self.recursive = bool(cfg.logs.recursive)
        self.rescan_interval = float(cfg.logs.rescan_interval)
        self.drain_seconds = float(cfg.logs.rotation_drain_seconds)
        self.max_line = int(cfg.logs.max_line_bytes)
        self.max_read = int(cfg.limits.max_read_mb_per_poll) << 20
        self.sink = sink
        self.saved = dict(saved or {})          # path -> {"ino", "dev", "pos"} from the last run
        self.current: dict[str, Handle] = {}
        self.draining: list[Handle] = []
        self.errors: dict[str, str] = {}
        self.rotations = 0
        self.truncations = 0
        self.oversized = 0
        self.behind = False                     # True while a file had more than we read in one go
        self._last_scan = 0.0
        self._scan_fast_until = 0.0             # rescan every poll until then (a file is mid-rotation)
        self._first_scan = True
        # Byte ranges [0, end) of files that existed before we started following them.
        # The backfill reads exactly these, so nothing is counted twice or skipped.
        self.backfill_ranges: dict[str, int] = {}
        self._backfill_ids: dict[str, tuple[int, int]] = {}     # path -> (inode, device) at that time

    # -- finding files -------------------------------------------------------------

    def _candidates(self) -> list[str]:
        found = []
        for directory in self.directories:
            if not os.path.isdir(directory):
                continue
            walker: Iterable[tuple[str, list[str], list[str]]]
            if self.recursive:
                walker = os.walk(directory, followlinks=False)
            else:
                try:
                    walker = [(directory, [], os.listdir(directory))]
                except OSError as exc:
                    self.errors[directory] = str(exc)
                    continue
            for root, _dirs, names in walker:
                for name in names:
                    if fnmatch.fnmatch(name, self.pattern):
                        found.append(os.path.join(root, name))
        return sorted(set(found))

    def _find_rotated(self, path: str, ino: int, dev: int) -> str | None:
        """Looks for the file our saved position belongs to, under its rotated name."""
        directory, base = os.path.split(path)
        try:
            names = os.listdir(directory)
        except OSError:
            return None
        for name in names:
            if name == base or not name.startswith(base):
                continue
            if name.endswith((".gz", ".bz2", ".xz", ".zst")):
                continue  # compressed copies have a new inode and can't be resumed anyway
            candidate = os.path.join(directory, name)
            try:
                st = os.stat(candidate)
            except OSError:
                continue
            if st.st_ino == ino and st.st_dev == dev:
                return candidate
        return None

    def scan(self, now: float | None = None) -> None:
        """Picks up log files that have appeared since the last scan."""
        now = time.monotonic() if now is None else now
        self._last_scan = now
        for path in self._candidates():
            if path in self.current:
                continue
            try:
                self._adopt(path, now)
                self.errors.pop(path, None)
            except OSError as exc:
                if self.errors.get(path) != str(exc):
                    log.warning("cannot open %s: %s", path, exc)
                self.errors[path] = str(exc)
        self._first_scan = False

    def _adopt(self, path: str, now: float) -> None:
        saved = self.saved.pop(path, None)
        st = os.stat(path)
        if saved:
            ino, dev, pos = int(saved.get("ino", 0)), int(saved.get("dev", 0)), int(saved.get("pos", 0))
            if st.st_ino == ino and st.st_dev == dev and st.st_size >= pos:
                self.current[path] = _open(path, pos)
                log.info("resuming %s at byte %d", path, pos)
                return
            # The file we were reading has been rotated away while we were stopped.
            # Finish it under its new name, then read the fresh file from the top.
            rotated = self._find_rotated(path, ino, dev)
            if rotated:
                try:
                    handle = _open(rotated, pos)
                    handle.until = now + self.drain_seconds
                    self.draining.append(handle)
                    log.info("finishing rotated file %s from byte %d", rotated, pos)
                except OSError as exc:
                    log.warning("cannot finish rotated file %s: %s", rotated, exc)
            else:
                log.warning("%s was rotated while the client was stopped and the old file is gone; "
                            "some entries were missed", path)
            self.current[path] = _open(path, 0)
            return
        if self._first_scan:
            # A file we have never seen, present at startup: follow it from its current
            # end. Whatever is already in it is the backfill's business.
            self.current[path] = _open(path, st.st_size)
            self.backfill_ranges[path] = st.st_size
            self._backfill_ids[path] = (st.st_ino, st.st_dev)
            log.info("following %s from byte %d", path, st.st_size)
        else:
            # A file that appeared while we were running is new in its entirety.
            self.current[path] = _open(path, 0)
            log.info("new log file %s", path)

    def open_for_backfill(self, path: str):
        """Opens the file a backfill range refers to, or returns None if it is gone.

        The range was noted for one particular file. If that file has been rotated
        since, the path now names a different one, and reading the same byte range
        from it would count lines that are also being followed live. So the file is
        looked for by inode, under its old name or a rotated one.
        """
        ino, dev = self._backfill_ids.get(path, (0, 0))
        for candidate in (path, self._find_rotated(path, ino, dev)):
            if not candidate:
                continue
            try:
                handle = open(candidate, "rb")  # noqa: SIM115
            except OSError:
                continue
            st = os.fstat(handle.fileno())
            if (st.st_ino, st.st_dev) == (ino, dev):
                return handle
            handle.close()
        return None

    # -- reading -------------------------------------------------------------------

    def _read(self, handle: Handle) -> int:
        total = 0
        while total < self.max_read:
            try:
                data = handle.fh.read(CHUNK)
            except OSError as exc:
                self.errors[handle.path] = str(exc)
                break
            if not data:
                break
            handle.pos += len(data)
            total += len(data)
            lines = (handle.buf + data).split(b"\n")
            handle.buf = lines.pop()
            if handle.skipping and lines:
                # The rest of an overlong line whose beginning is already gone.
                lines.pop(0)
                handle.skipping = False
            if len(handle.buf) > self.max_line:
                # A "line" that never ends is not an access log entry. Drop it so the
                # buffer cannot grow without bound, and remember to drop its tail too.
                handle.buf = b""
                if not handle.skipping:
                    self.oversized += 1
                handle.skipping = True
            if lines:
                kept = [line for line in lines if len(line) <= self.max_line]
                self.oversized += len(lines) - len(kept)
                if kept:
                    self.sink(handle.path, kept)
            if len(data) < CHUNK:
                break
        else:
            self.behind = True
        return total

    def poll(self) -> int:
        """Reads whatever is new in every file. Returns the number of bytes read."""
        now = time.monotonic()
        wait = 1.0 if now < self._scan_fast_until else self.rescan_interval
        if now - self._last_scan >= wait or self._first_scan:
            self.scan(now)
        self.behind = False
        total = 0
        for path, handle in list(self.current.items()):
            try:
                st = os.stat(path)
            except FileNotFoundError:
                # Mid-rotation (renamed, not yet recreated) or removed for good. Keep
                # reading what we have; a rescan picks the new file up when it appears.
                handle.until = now + self.drain_seconds
                self.draining.append(handle)
                del self.current[path]
                self.rotations += 1
                self._scan_fast_until = now + self.drain_seconds
                continue
            except OSError as exc:
                self.errors[path] = str(exc)
                continue
            if st.st_ino != handle.ino or st.st_dev != handle.dev:
                log.info("%s was rotated; draining the old file for %ds", path, self.drain_seconds)
                handle.until = now + self.drain_seconds
                self.draining.append(handle)
                self.rotations += 1
                try:
                    self.current[path] = _open(path, 0)
                except OSError as exc:
                    self.errors[path] = str(exc)
                    del self.current[path]
            elif st.st_size < handle.committed:
                log.info("%s was truncated; reading from the start", path)
                handle.fh.seek(0)
                handle.pos = 0
                handle.buf = b""
                handle.skipping = False
                self.truncations += 1
        for handle in list(self.draining):
            read = self._read(handle)
            total += read
            if read == 0 and now > handle.until:
                handle.close()
                self.draining.remove(handle)
        for handle in self.current.values():
            total += self._read(handle)
        return total

    # -- bookkeeping ---------------------------------------------------------------

    def positions(self) -> dict:
        """What to save so the next run can resume: one entry per followed path."""
        out = {path: {"ino": h.ino, "dev": h.dev, "pos": h.committed} for path, h in self.current.items()}
        # Positions that were saved for files we have not seen again yet are kept, in
        # case the file is only temporarily missing.
        for path, saved in self.saved.items():
            out.setdefault(path, saved)
        return out

    def status(self) -> dict:
        return {
            "files": len(self.current),
            "draining": len(self.draining),
            "rotations": self.rotations,
            "truncations": self.truncations,
            "oversized": self.oversized,
            "behind": self.behind,
            "errors": len(self.errors),
        }

    def close(self) -> None:
        for handle in list(self.current.values()) + self.draining:
            handle.close()
        self.current.clear()
        self.draining.clear()
