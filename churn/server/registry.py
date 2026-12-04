"""Who is allowed to send data.

Every client that has ever knocked is listed here with one of four states:

  pending    has registered and is waiting for an admin. Its data is ignored.
  approved   may send data, which is stored and shown.
  suspended  was approved, is currently told to stop. Its stored data is kept.
  denied     was refused. Remembered so the same key cannot keep asking.

The registry is one small JSON file, rewritten whole whenever something changes. The
web server's main loop reads the in-memory copy on every incoming packet, so lookups
never touch the disk.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time

from .. import wire

log = logging.getLogger("churn.server.registry")

PENDING, APPROVED, SUSPENDED, DENIED = "pending", "approved", "suspended", "denied"
STATES = (PENDING, APPROVED, SUSPENDED, DENIED)


class Registry:
    def __init__(self, path: str, max_pending: int, pending_expire_days: float):
        self.path = path
        self.max_pending = max_pending
        self.pending_expire = pending_expire_days * 86400
        self.lock = threading.RLock()
        self.clients: dict[str, dict] = {}
        self._keys: dict[str, object] = {}       # client id -> loaded public key
        self._dirty = False
        self._load()

    # -- persistence ---------------------------------------------------------------

    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as handle:
                data = json.load(handle)
            clients = data.get("clients", {}) if isinstance(data, dict) else {}
            self.clients = {cid: rec for cid, rec in clients.items() if isinstance(rec, dict)}
        except FileNotFoundError:
            self.clients = {}
        except (OSError, ValueError) as exc:
            # Refuse to start with an unreadable registry: carrying on would silently
            # forget every approval and overwrite the file.
            raise RuntimeError(f"cannot read the client registry {self.path}: {exc}") from exc

    def save(self, force: bool = False) -> None:
        with self.lock:
            if not (self._dirty or force):
                return
            payload = json.dumps({"version": 1, "clients": self.clients}, indent=1, sort_keys=True)
            self._dirty = False
        tmp = self.path + ".tmp"
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(tmp, self.path)

    # -- reading -------------------------------------------------------------------

    def get(self, client_id: str) -> dict | None:
        return self.clients.get(client_id)

    def status(self, client_id: str) -> str | None:
        record = self.clients.get(client_id)
        return record["status"] if record else None

    def public_key(self, client_id: str):
        key = self._keys.get(client_id)
        if key is None:
            record = self.clients.get(client_id)
            if record is None:
                return None
            key = wire.load_public_key(record["public_key"])
            self._keys[client_id] = key
        return key

    def by_status(self, *states: str) -> list[dict]:
        with self.lock:
            rows = [dict(rec) for rec in self.clients.values() if rec["status"] in states]
        rows.sort(key=lambda rec: (rec.get("name") or "").lower())
        return rows

    def approved_ids(self) -> list[str]:
        """Clients whose data is on file: approved ones, and suspended ones too."""
        with self.lock:
            return [cid for cid, rec in self.clients.items() if rec["status"] in (APPROVED, SUSPENDED)]

    # -- registration --------------------------------------------------------------

    def register(self, client_id: str, public_key_pem: str, info: dict, remote: str) -> dict:
        """Records a registration request. Returns the client's record."""
        now = int(time.time())
        with self.lock:
            record = self.clients.get(client_id)
            if record is None:
                self._expire_pending(now)
                pending = sum(1 for rec in self.clients.values() if rec["status"] == PENDING)
                if pending >= self.max_pending:
                    raise OverflowError("too many clients are waiting for approval")
                record = {
                    "id": client_id,
                    "public_key": public_key_pem,
                    "status": PENDING,
                    "first_seen": now,
                    "backfill": None,
                    "label": "",
                }
                self.clients[client_id] = record
                log.info("new client %s (%s) is asking for approval",
                         wire.fingerprint(client_id), str(info.get("name", ""))[:80])
            record["name"] = str(info.get("name") or "")[:255]
            record["version"] = str(info.get("version") or "")[:40]
            record["os"] = str(info.get("os") or "")[:80]
            record["interval"] = int(info.get("interval") or 5)
            record["remote"] = remote[:64]
            record["last_register"] = now
            self._dirty = True
            return dict(record)

    def _expire_pending(self, now: int) -> None:
        stale = [cid for cid, rec in self.clients.items()
                 if rec["status"] == PENDING and now - rec.get("last_register", rec["first_seen"]) > self.pending_expire]
        for cid in stale:
            del self.clients[cid]
            self._keys.pop(cid, None)
        if stale:
            self._dirty = True

    def claim_backfill(self, client_id: str) -> bool:
        """True exactly once per client: the first time an approved client registers.

        The backfill may only ever happen once, or today's traffic would be counted
        twice. Handing out the permission is what marks it as used.
        """
        with self.lock:
            record = self.clients.get(client_id)
            if record is None or record["status"] != APPROVED or record.get("backfill"):
                return False
            record["backfill"] = int(time.time())
            self._dirty = True
            return True

    # -- admin actions -------------------------------------------------------------

    def set_status(self, client_id: str, status: str, by: str) -> dict:
        if status not in STATES:
            raise ValueError(f"unknown status {status!r}")
        with self.lock:
            record = self.clients.get(client_id)
            if record is None:
                raise KeyError(client_id)
            previous = record["status"]
            record["status"] = status
            record["status_by"] = by
            record["status_at"] = int(time.time())
            if status == APPROVED and previous == PENDING:
                record["approved_by"] = by
                record["approved_at"] = record["status_at"]
            self._dirty = True
            log.info("client %s (%s): %s -> %s by %s",
                     wire.fingerprint(client_id), record.get("name", ""), previous, status, by)
            result = dict(record)
        self.save()
        return result

    def set_label(self, client_id: str, label: str) -> dict:
        with self.lock:
            record = self.clients.get(client_id)
            if record is None:
                raise KeyError(client_id)
            record["label"] = label.strip()[:120]
            self._dirty = True
            result = dict(record)
        self.save()
        return result

    def remove(self, client_id: str, by: str) -> dict | None:
        with self.lock:
            record = self.clients.pop(client_id, None)
            self._keys.pop(client_id, None)
            self._dirty = True
        if record:
            log.info("client %s (%s) removed by %s", wire.fingerprint(client_id), record.get("name", ""), by)
        self.save()
        return record

    def touch(self, client_id: str, seen: int, **fields) -> None:
        """Notes that a client was heard from. Saved lazily, by the housekeeping loop."""
        record = self.clients.get(client_id)
        if record is not None:
            record["last_seen"] = seen
            record.update(fields)
            self._dirty = True


def display_name(record: dict) -> str:
    return record.get("label") or record.get("name") or wire.fingerprint(record["id"])
