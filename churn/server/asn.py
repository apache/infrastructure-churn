"""Which network does an address belong to?

This loads the same three datasets, from the same places, as sg2.py (Socket Gnome):

  pyasn.dat     a BGP routing table snapshot: announced prefix -> AS number
  asnames.json  AS number -> the operator's registered name
  ipdata.json   addresses of ASF infrastructure -> host name

and applies the same two caveats.

First, no AS may legitimately announce an IPv4 block wider than a /8, yet routing
tables contain such entries anyway (AS32653 has turned up owning 128.0.0.0/2). Taking
those at face value would attribute a quarter of the internet to one operator, so an
announcement shorter than /8 is ignored and the address is treated as unrouted.

Second, an address that no announcement covers is not dropped. It is filed under a
block of its own, a /24 for IPv4 or a /64 for IPv6, with AS number 0.

Files are downloaded into a temporary name and renamed into place only when complete,
so an interrupted download can never leave a truncated routing table behind.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import logging
import os
import threading
import time
import warnings

import requests

with warnings.catch_warnings():
    # pyasn ships a regular expression with an invalid escape sequence.
    warnings.simplefilter("ignore", SyntaxWarning)
    import pyasn

log = logging.getLogger("churn.server.asn")

AS_UNKNOWN = 0          # no route covers the address
AS_PRIVATE = -1         # loopback, RFC 1918, link-local and the like

SPECIAL_NAMES = {
    AS_UNKNOWN: "Unrouted or unknown network",
    AS_PRIVATE: "Private or local network",
}


def is_local(address: str) -> bool:
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return False
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def fallback_prefix(address: str) -> str:
    """The block an unrouted address is filed under: its /24, or /64 for IPv6."""
    try:
        length = 64 if ":" in address else 24
        return str(ipaddress.ip_network(f"{address}/{length}", strict=False))
    except ValueError:
        return "invalid"


@functools.lru_cache(maxsize=200_000)
def address_block(address: str) -> str:
    """The small block an address sits in: its /24, or its /56 for IPv6.

    This is what the dashboard's "grouped" view of the address list files addresses
    under. It has nothing to do with routing: a /24 is the smallest block of IPv4 that
    is handed out as a unit, and a /56 is what a typical IPv6 customer line gets, so
    addresses that share one very often belong to the same owner. (The fallback for
    unrouted addresses above uses /64, because there the question is a different one.)

    The answers are remembered, because the query that groups by block asks for the
    same addresses over and over.
    """
    try:
        length = 56 if ":" in address else 24
        return str(ipaddress.ip_network(f"{address}/{length}", strict=False))
    except ValueError:
        return "invalid"


def prefix_is_plausible(cidr: str, min_ipv4_prefix: int) -> bool:
    """False for an IPv4 block wider than any AS may own."""
    if ":" in cidr:
        return True
    _, _, length = cidr.partition("/")
    try:
        return int(length) >= min_ipv4_prefix
    except ValueError:
        return True


class IPData:
    """The three datasets, kept fresh, with a cache in front of the lookups."""

    CACHE_MAX = 500_000

    def __init__(self, cfg):
        self.cfg = cfg.ipdata
        self.directory = self.cfg.directory
        self.min_ipv4_prefix = int(self.cfg.min_ipv4_prefix)
        self.max_age = float(self.cfg.max_age_days) * 86400
        self.files = {
            "pyasn": (os.path.join(self.directory, "pyasn.dat"), self.cfg.pyasn_url),
            "asnames": (os.path.join(self.directory, "asnames.json"), self.cfg.asnames_url),
            "known": (os.path.join(self.directory, "ipdata.json"), self.cfg.known_hosts_url),
        }
        self.db = None
        self.known: dict[str, str] = {}
        self.loaded_at = 0.0
        self.error = ""
        self._cache: dict[str, tuple[int, str]] = {}
        self._names: dict[int, str] = {}
        self._lock = threading.Lock()

    # -- datasets ------------------------------------------------------------------

    def _ensure(self, path: str, url: str, force: bool = False) -> bool:
        """Downloads one file if it is missing or stale. True if a new copy arrived."""
        have = os.path.isfile(path) and os.path.getsize(path) > 0
        if have and not force and time.time() - os.path.getmtime(path) < self.max_age:
            return False
        if not url:
            return False
        log.info("%s %s from %s", "refreshing" if have else "downloading", os.path.basename(path), url)
        tmp = f"{path}.{os.getpid()}.part"
        try:
            written = 0
            with requests.get(url, timeout=float(self.cfg.download_timeout), stream=True) as response:
                response.raise_for_status()
                with open(tmp, "wb") as handle:
                    for chunk in response.iter_content(chunk_size=1 << 16):
                        handle.write(chunk)
                        written += len(chunk)
            if written == 0:
                raise OSError("empty response")
            os.replace(tmp, path)
            log.info("%s: %.1f MiB", os.path.basename(path), written / 1048576)
            return True
        except Exception as exc:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            if have:
                log.warning("could not refresh %s (%s); keeping the existing copy", path, exc)
            else:
                log.error("could not download %s: %s", url, exc)
            return False

    def refresh(self, force: bool = False) -> bool:
        """Fetches whatever is missing or old, then (re)loads if anything changed."""
        os.makedirs(self.directory, exist_ok=True)
        changed = False
        for path, url in self.files.values():
            changed = self._ensure(path, url, force) or changed
        if changed or self.db is None:
            self.load()
        return changed

    def load(self) -> None:
        """Reads the datasets from disk. Lookups keep working on the old ones meanwhile."""
        dat, names, known = (self.files[k][0] for k in ("pyasn", "asnames", "known"))
        if os.path.isfile(dat):
            try:
                kwargs = {"as_names_file": names} if os.path.isfile(names) else {}
                db = pyasn.pyasn(dat, **kwargs)
            except Exception as exc:
                self.error = f"could not load {dat}: {exc}"
                log.error(self.error)
                db = None
        else:
            self.error = f"{dat} is missing; addresses will be grouped by /24 and /64 only"
            log.warning(self.error)
            db = None
        hosts: dict[str, str] = {}
        try:
            with open(known, encoding="utf-8") as handle:
                raw = json.load(handle)
            if isinstance(raw, dict):
                hosts = {str(k): str(v) for k, v in raw.items()}
        except (OSError, ValueError) as exc:
            log.warning("could not read %s (%s); ASF hosts will not be labelled", known, exc)
        with self._lock:
            if db is not None:
                self.db = db
                self.error = ""
            self.known = hosts
            self._cache = {}
            self._names = {}
            self.loaded_at = time.time()
        log.info("IP data loaded: routing table %s, %d known hosts",
                 "ready" if self.db is not None else "unavailable", len(hosts))

    # -- lookups -------------------------------------------------------------------

    def lookup(self, address: str) -> tuple[int, str]:
        """(AS number, prefix) for an address. Never fails: see the module docstring."""
        hit = self._cache.get(address)
        if hit is not None:
            return hit
        asn: int | None = None
        prefix: str | None = None
        if is_local(address):
            result = (AS_PRIVATE, fallback_prefix(address))
        else:
            db = self.db
            if db is not None:
                try:
                    asn, prefix = db.lookup(address)
                except Exception:  # pyasn raises bare exceptions on malformed input
                    asn, prefix = None, None
                if prefix and not prefix_is_plausible(prefix, self.min_ipv4_prefix):
                    # An announcement no AS may make. Ignore it, as sg2.py does.
                    asn, prefix = None, None
            result = (int(asn), prefix) if asn and prefix else (AS_UNKNOWN, fallback_prefix(address))
        if len(self._cache) >= self.CACHE_MAX:
            self._cache = {}
        self._cache[address] = result
        return result

    def as_name(self, asn: int) -> str:
        if asn in SPECIAL_NAMES:
            return SPECIAL_NAMES[asn]
        hit = self._names.get(asn)
        if hit is not None:
            return hit
        name = None
        db = self.db
        if db is not None:
            try:
                name = db.get_as_name(asn)
            except Exception:
                name = None
        name = name or f"AS{asn} (no registry name)"
        self._names[asn] = name
        return name

    def known_host(self, address: str) -> str:
        return self.known.get(address, "")

    def status(self) -> dict:
        ages = {}
        for key, (path, _url) in self.files.items():
            ages[key] = int(time.time() - os.path.getmtime(path)) if os.path.isfile(path) else None
        return {
            "routing_table": self.db is not None,
            "known_hosts": len(self.known),
            "file_age_seconds": ages,
            "min_ipv4_prefix": self.min_ipv4_prefix,
            "error": self.error,
        }
