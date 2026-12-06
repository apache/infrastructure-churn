"""One SQLite file per client: everything Churn remembers about a machine.

Two kinds of data are kept.

*Points* are the time series behind the charts. Every packet is added into three
rows per site at once: the 5-second row for its own interval, the 1-minute row it
falls into and the 10-minute row it falls into. Each tier is kept for a different
length of time (2 hours, 48 hours, 30 days), which is what makes a month of history
affordable. Because packets are simply added to whatever is already there, it does
not matter in which order they arrive or whether a minute is delivered in pieces;
that is what lets the backfill and a client catching up after an outage use the
same path as live data.

*Tallies* are the top lists: per address, per network prefix, per user agent, and
per URI, Host header and country. They are counted in 10-minute buckets (kept 48
hours) and in daily buckets (kept 30 days). A bucket that has closed is trimmed to
its busiest entries, so the long tail of one-off visitors does not pile up forever.

One more tally, the *pairs*, records which user agent each address sent. It is what
lets the dashboard zoom in on one origin and list its user agents, or on one user
agent and list where it comes from. Pairs are the most numerous thing there is, so
the user agent is stored as a number (see text_id) with its text kept once, and a
closed bucket keeps only its busiest pairs plus the leading few of every address
and user agent that made the top lists.

The *paths* tally is the same idea one step further: which path an address asked
for, with which user agent. Clients send it from the version that introduced it on.
Paths are numbered like user agents, and a closed bucket keeps its busiest rows and
the most requested path of every address that made the address list.

Each store is only ever written by one thread (its ingest worker). The dashboard
reads through separate read-only connections, which SQLite's write-ahead log allows
without either side waiting for the other.
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import sqlite3
import time
from typing import Any

from . import sketch as sk
from . import useragents as ua

log = logging.getLogger("churn.server.store")

TIER_RAW, TIER_MINUTE, TIER_TEN = 0, 1, 2
TIER_STEP = {TIER_MINUTE: 60, TIER_TEN: 600}
FINE = 600
DAY = 86400
RES_FINE, RES_DAY = 0, 1

# Columns that were added to a table after the first databases were made. A database
# from before gets them when it is next opened; rows from before keep the default.
ADDED_COLUMNS = {
    "ua_stats": ("dur INTEGER NOT NULL DEFAULT 0", "e4 INTEGER NOT NULL DEFAULT 0", "e5 INTEGER NOT NULL DEFAULT 0"),
}

# Of every address and every user agent that is in a closed bucket's top lists, this
# many of its pairs are kept whatever their size, so that zooming in on something
# the dashboard lists always has something to show.
PAIRS_PER_MEMBER = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS points (
    tier INTEGER NOT NULL, site TEXT NOT NULL, ts INTEGER NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (tier, site, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sites (
    site TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ip_stats (
    res INTEGER NOT NULL, bucket INTEGER NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL,
    asn INTEGER NOT NULL DEFAULT 0, prefix TEXT NOT NULL DEFAULT '',
    reqs INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, dur INTEGER NOT NULL DEFAULT 0,
    e4 INTEGER NOT NULL DEFAULT 0, e5 INTEGER NOT NULL DEFAULT 0,
    browser INTEGER NOT NULL DEFAULT 0, bot INTEGER NOT NULL DEFAULT 0, tool INTEGER NOT NULL DEFAULT 0,
    fake INTEGER NOT NULL DEFAULT 0, other INTEGER NOT NULL DEFAULT 0,
    uas INTEGER NOT NULL DEFAULT 0,
    UNIQUE (res, bucket, site, ip));
CREATE INDEX IF NOT EXISTS ip_stats_net ON ip_stats (res, bucket, site, prefix);
CREATE TABLE IF NOT EXISTS net_stats (
    res INTEGER NOT NULL, bucket INTEGER NOT NULL, site TEXT NOT NULL, prefix TEXT NOT NULL,
    asn INTEGER NOT NULL DEFAULT 0,
    reqs INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, dur INTEGER NOT NULL DEFAULT 0,
    e4 INTEGER NOT NULL DEFAULT 0, e5 INTEGER NOT NULL DEFAULT 0,
    browser INTEGER NOT NULL DEFAULT 0, bot INTEGER NOT NULL DEFAULT 0, tool INTEGER NOT NULL DEFAULT 0,
    fake INTEGER NOT NULL DEFAULT 0, other INTEGER NOT NULL DEFAULT 0,
    ips INTEGER NOT NULL DEFAULT 0,
    UNIQUE (res, bucket, site, prefix));
CREATE TABLE IF NOT EXISTS ua_stats (
    res INTEGER NOT NULL, bucket INTEGER NOT NULL, site TEXT NOT NULL, ua TEXT NOT NULL,
    verdict INTEGER NOT NULL, reason INTEGER NOT NULL, family TEXT NOT NULL DEFAULT '', agent TEXT NOT NULL DEFAULT '',
    reqs INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, dur INTEGER NOT NULL DEFAULT 0,
    e4 INTEGER NOT NULL DEFAULT 0, e5 INTEGER NOT NULL DEFAULT 0,
    UNIQUE (res, bucket, site, ua, verdict, reason));
CREATE TABLE IF NOT EXISTS pair_stats (
    res INTEGER NOT NULL, bucket INTEGER NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL,
    agent INTEGER NOT NULL, verdict INTEGER NOT NULL, reason INTEGER NOT NULL,
    asn INTEGER NOT NULL DEFAULT 0, prefix TEXT NOT NULL DEFAULT '',
    reqs INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, dur INTEGER NOT NULL DEFAULT 0,
    e4 INTEGER NOT NULL DEFAULT 0, e5 INTEGER NOT NULL DEFAULT 0,
    UNIQUE (res, bucket, site, ip, agent, verdict, reason));
CREATE INDEX IF NOT EXISTS pair_stats_agent ON pair_stats (res, bucket, agent);
CREATE TABLE IF NOT EXISTS agent_names (
    agent INTEGER PRIMARY KEY, ua TEXT NOT NULL, family TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS agent_names_name ON agent_names (name);
CREATE TABLE IF NOT EXISTS path_stats (
    res INTEGER NOT NULL, bucket INTEGER NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL,
    agent INTEGER NOT NULL, uri INTEGER NOT NULL,
    asn INTEGER NOT NULL DEFAULT 0, prefix TEXT NOT NULL DEFAULT '',
    reqs INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, dur INTEGER NOT NULL DEFAULT 0,
    errs INTEGER NOT NULL DEFAULT 0,
    UNIQUE (res, bucket, site, ip, agent, uri));
CREATE INDEX IF NOT EXISTS path_stats_agent ON path_stats (res, bucket, agent);
CREATE TABLE IF NOT EXISTS uri_names (uri INTEGER PRIMARY KEY, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dim_stats (
    res INTEGER NOT NULL, bucket INTEGER NOT NULL, site TEXT NOT NULL, dim TEXT NOT NULL, key TEXT NOT NULL,
    reqs INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, dur INTEGER NOT NULL DEFAULT 0,
    errs INTEGER NOT NULL DEFAULT 0,
    UNIQUE (res, bucket, site, dim, key));
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, level TEXT NOT NULL, key TEXT NOT NULL,
    severity TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1, details TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS findings_active ON findings (active, kind, level, key);
"""

_COUNTERS = "reqs=reqs+excluded.reqs, bytes=bytes+excluded.bytes, dur=dur+excluded.dur"
_VERDICTS = ("browser=browser+excluded.browser, bot=bot+excluded.bot, tool=tool+excluded.tool, "
             "fake=fake+excluded.fake, other=other+excluded.other")

IP_UPSERT = f"""
INSERT INTO ip_stats (res, bucket, site, ip, asn, prefix, reqs, bytes, dur, e4, e5, browser, bot, tool, fake, other, uas)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (res, bucket, site, ip) DO UPDATE SET asn=excluded.asn, prefix=excluded.prefix, {_COUNTERS},
    e4=e4+excluded.e4, e5=e5+excluded.e5, {_VERDICTS}, uas=uas|excluded.uas"""

NET_UPSERT = f"""
INSERT INTO net_stats (res, bucket, site, prefix, asn, reqs, bytes, dur, e4, e5, browser, bot, tool, fake, other)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (res, bucket, site, prefix) DO UPDATE SET asn=excluded.asn, {_COUNTERS},
    e4=e4+excluded.e4, e5=e5+excluded.e5, {_VERDICTS}"""

UA_UPSERT = f"""
INSERT INTO ua_stats (res, bucket, site, ua, verdict, reason, family, agent, reqs, bytes, dur, e4, e5)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (res, bucket, site, ua, verdict, reason) DO UPDATE SET {_COUNTERS},
    e4=e4+excluded.e4, e5=e5+excluded.e5"""

PAIR_UPSERT = f"""
INSERT INTO pair_stats (res, bucket, site, ip, agent, verdict, reason, asn, prefix, reqs, bytes, dur, e4, e5)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (res, bucket, site, ip, agent, verdict, reason) DO UPDATE SET asn=excluded.asn, prefix=excluded.prefix,
    {_COUNTERS}, e4=e4+excluded.e4, e5=e5+excluded.e5"""

DIM_UPSERT = f"""
INSERT INTO dim_stats (res, bucket, site, dim, key, reqs, bytes, dur, errs)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (res, bucket, site, dim, key) DO UPDATE SET {_COUNTERS}, errs=errs+excluded.errs"""

PATH_UPSERT = f"""
INSERT INTO path_stats (res, bucket, site, ip, agent, uri, asn, prefix, reqs, bytes, dur, errs)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (res, bucket, site, ip, agent, uri) DO UPDATE SET asn=excluded.asn, prefix=excluded.prefix,
    {_COUNTERS}, errs=errs+excluded.errs"""

POINT_UPSERT = """
INSERT INTO points (tier, site, ts, data) VALUES (?, ?, ?, ?)
ON CONFLICT (tier, site, ts) DO UPDATE SET data=excluded.data"""

# System statistics are kept as sums plus a sample count, so that rows can be added
# together and still give a correct average. These are the exceptions.
SYS_LAST = ("mem_total", "swap_total", "uptime", "ncpu")       # keep the newest value
SYS_SUMS = ("cpu", "user", "system", "iowait", "steal", "mem", "cached", "swap",
            "l1", "l5", "l15", "rx", "tx", "dr", "dw", "ap_n", "ap_cpu", "ap_rss", "sp", "n")

MAX_SITES_PER_PACKET = 2000
MAX_ROWS_PER_PACKET = 50_000


class PacketError(ValueError):
    """A packet that cannot be used. The message is safe to log."""


@functools.lru_cache(maxsize=200_000)
def text_id(text: str) -> int:
    """The number a user agent string or a path goes by in the pairs and paths tables.

    It is worked out from the text alone, so the dashboard can ask for a user agent
    without a lookup, and two machines give the same string the same number. 63 bits
    are plenty: two different strings sharing a number would take billions of them.
    """
    digest = hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=8).digest()
    return int.from_bytes(digest, "big") >> 1


agent_id = text_id


def _n(value) -> int:
    """A non-negative integer from untrusted input."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return number if number > 0 else 0


def _counts(value, limit: int = 200, key_len: int = 32) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, count in list(value.items())[:limit]:
        out[str(key)[:key_len]] = _n(count)
    return out


def merge_sys(dst: dict, src: dict) -> None:
    for key, value in src.items():
        if key == "cores":
            cores = dst.get("cores")
            if cores is None or len(cores) != len(value):
                dst["cores"] = list(value)
            else:
                dst["cores"] = [a + b for a, b in zip(cores, value)]
        elif key in SYS_LAST:
            dst[key] = value
        elif key.endswith("_max"):
            if value > dst.get(key, 0):
                dst[key] = value
        else:
            dst[key] = dst.get(key, 0) + value


def merge_point(dst: dict, src: dict) -> None:
    """Adds one point into another. Used for every tier and by the dashboard queries."""
    for key in ("r", "b", "ds", "e4", "e5"):
        dst[key] = dst.get(key, 0) + src.get(key, 0)
    for key in ("dm", "pk"):
        if src.get(key, 0) > dst.get(key, 0):
            dst[key] = src[key]
    hist = src.get("dh")
    if hist:
        mine = dst.get("dh")
        if not mine:
            dst["dh"] = list(hist)
        else:
            if len(mine) < len(hist):
                mine.extend([0] * (len(hist) - len(mine)))
            for index, count in enumerate(hist):
                mine[index] += count
    for key in ("st", "m", "pr"):
        counts = src.get(key)
        if counts:
            mine = dst.setdefault(key, {})
            for name, count in counts.items():
                mine[name] = mine.get(name, 0) + count
    verdicts = src.get("v")
    if verdicts:
        mine = dst.get("v")
        dst["v"] = list(verdicts) if not mine else [a + b for a, b in zip(mine, verdicts)]
    system = src.get("sys")
    if system:
        merge_sys(dst.setdefault("sys", {}), system)


def system_point(system: dict, span: int) -> dict:
    """Turns the client's system sample into the summable form stored in a point."""
    def num(key, default=0.0):
        value = system.get(key, default)
        return value if isinstance(value, (int, float)) and value == value else default

    cpu = min(100.0, max(0.0, num("cpu")))
    sent_load = system.get("load")
    load = [float(v) for v in (sent_load if isinstance(sent_load, list) else [])[:3]
            if isinstance(v, (int, float))] + [0.0, 0.0, 0.0]
    sent_cores = system.get("cores")
    cores = [min(100.0, max(0.0, float(v))) for v in (sent_cores if isinstance(sent_cores, list) else [])[:1024]
             if isinstance(v, (int, float))]
    mem_used = _n(num("mem_used"))
    return {
        "n": 1,
        "sp": max(0.001, min(3600.0, num("span", span))),
        "cpu": cpu, "cpu_max": cpu,
        "user": num("user"), "system": num("system"), "iowait": num("iowait"), "steal": num("steal"),
        "mem": mem_used, "mem_max": mem_used, "mem_total": _n(num("mem_total")),
        "cached": _n(num("mem_cached")),
        "swap": _n(num("swap_used")), "swap_total": _n(num("swap_total")),
        "l1": load[0], "l1_max": load[0], "l5": load[1], "l15": load[2],
        "rx": _n(num("rx")), "tx": _n(num("tx")),
        "dr": _n(num("disk_read")), "dw": _n(num("disk_write")),
        "ap_n": _n(num("apache_procs")), "ap_cpu": max(0.0, num("apache_cpu")), "ap_rss": _n(num("apache_rss")),
        "cores": cores, "ncpu": len(cores),
        "uptime": _n(num("uptime")),
    }


class ClientStore:
    """The writing side of one client's database."""

    POINT_CACHE_MAX = 4000

    def __init__(self, path: str, cfg, ipdata, classifier: ua.UAClassifier):
        self.path = path
        self.cfg = cfg
        self.ipdata = ipdata
        self.classifier = classifier
        self.conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA temp_store=MEMORY")
        self.conn.executescript(SCHEMA)
        for table, columns in ADDED_COLUMNS.items():
            have = {row[1] for row in self.conn.execute(f"PRAGMA table_info({table})")}
            for column in columns:
                if column.split()[0] not in have:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
        self.conn.create_function("agent_id", 1, agent_id, deterministic=True)
        row = self.conn.execute("SELECT value FROM meta WHERE key='last_seq'").fetchone()
        self.last_seq = int(row[0]) if row else 0
        self._points: dict[tuple, list] = {}      # (tier, site, ts) -> [data, Sketch or None]
        self._ip: dict[tuple, list] = {}
        self._net: dict[tuple, list] = {}
        self._ua: dict[tuple, list] = {}
        self._dim: dict[tuple, list] = {}
        self._pair: dict[tuple, list] = {}
        self._names: dict[int, tuple] = {}         # agent number -> (text, family, name)
        self._path: dict[tuple, list] = {}
        self._uris: dict[int, str] = {}            # path number -> its text
        self._sites: dict[str, int] = {}
        self._dirty: set[tuple[int, int]] = set()  # (res, bucket) changed since their last trim
        self._last_flush = time.monotonic()
        self._last_prune = 0.0
        self._last_day_trim = 0.0
        self._last_name_prune = 0.0
        self.last_detect = 0.0
        self.packets = 0
        self.rejected = 0

    # -- points --------------------------------------------------------------------

    def _point(self, tier: int, site: str, ts: int) -> list:
        key = (tier, site, ts)
        entry = self._points.get(key)
        if entry is None:
            row = self.conn.execute(
                "SELECT data FROM points WHERE tier=? AND site=? AND ts=?", (tier, site, ts)).fetchone()
            data = json.loads(row[0]) if row else {}
            sketch = None
            if tier != TIER_RAW:
                sketch = sk.Sketch.load(data.get("u")) if row else sk.Sketch()
            entry = self._points[key] = [data, sketch]
        return entry

    def _apply(self, site: str, start: int, live: bool, delta: dict, hashes) -> None:
        for tier in (TIER_RAW, TIER_MINUTE, TIER_TEN):
            if tier == TIER_RAW:
                if not live:
                    continue
                ts = start
            else:
                step = TIER_STEP[tier]
                ts = start // step * step
            data, sketch = self._point(tier, site, ts)
            merge_point(data, delta)
            if sketch is None:
                data["u"] = max(_n(data.get("u")), len(hashes))
            else:
                sketch.update(hashes)
                data["u"] = sketch.dump()
            self.conn.execute(POINT_UPSERT, (tier, site, ts, json.dumps(data, separators=(",", ":"))))

    def _shrink_point_cache(self) -> None:
        if len(self._points) <= self.POINT_CACHE_MAX:
            return
        # Everything in the cache has already been written, so dropping the older half
        # costs nothing but a re-read should one of those rows be touched again.
        keys = sorted(self._points, key=lambda key: key[2])
        for key in keys[: len(keys) // 2]:
            del self._points[key]

    # -- ingest --------------------------------------------------------------------

    def ingest(self, packet: dict, seq: int, now: float) -> dict:
        """Adds one verified packet. Returns a small summary for the live overview."""
        kind = packet.get("kind")
        if kind not in ("live", "late"):
            raise PacketError(f"unknown packet kind {kind!r}")
        try:
            start = int(packet["start"])
            span = int(packet.get("span", 5))
        except (KeyError, TypeError, ValueError):
            raise PacketError("packet has no usable start time") from None
        if not 1 <= span <= 3600:
            raise PacketError("packet span is out of range")
        if start > now + 600 or start < now - float(self.cfg.retention.days) * DAY:
            raise PacketError("packet time is outside the window that is kept")
        live = kind == "live"
        site_names = packet.get("site_names")
        sites = packet.get("sites")
        agents = packet.get("agents")
        origins = packet.get("origins")
        if not isinstance(site_names, list) or not isinstance(sites, dict):
            raise PacketError("packet has no site list")
        if not isinstance(agents, list) or not isinstance(origins, list):
            raise PacketError("packet has no origin list")
        # Clients from before paths were reported per address send neither of these.
        path_names = packet.get("path_names")
        paths = packet.get("paths")
        if not isinstance(path_names, list) or not isinstance(paths, list):
            path_names, paths = [], []
        if (len(sites) > MAX_SITES_PER_PACKET or len(origins) > MAX_ROWS_PER_PACKET
                or len(paths) > MAX_ROWS_PER_PACKET):
            raise PacketError("packet is larger than the server accepts")
        site_names = [str(s)[:120] for s in site_names]

        bucket = start // FINE * FINE
        verdicts: dict[str, list[int]] = {}
        all_verdicts = [0, 0, 0, 0, 0]
        hashes: dict[str, set] = {}
        all_hashes: set[int] = set()
        classified: dict[tuple, tuple] = {}
        lookup = self.ipdata.lookup
        classify = self.classifier.classify
        wrong_network = ua.R["wrong-network"]

        for row in origins:
            try:
                si, ip, ai, flags, reqs, nbytes, dur, e4, e5 = row
                site = site_names[si]
                agent_row = agents[ai]
            except (ValueError, TypeError, IndexError):
                continue
            reqs = _n(reqs)
            if not reqs:
                continue
            nbytes, dur, e4, e5 = _n(nbytes), _n(dur), _n(e4), _n(e5)
            ckey = (ai, flags)
            verdict_row = classified.get(ckey)
            if verdict_row is None:
                try:
                    text, hints, platform, mobile = agent_row
                except (ValueError, TypeError):
                    text, hints, platform, mobile = "", None, None, None
                if flags & 2:
                    hints = None        # CORS preflights never carry client hints
                verdict_row = classified[ckey] = classify(
                    str(text or ""), None if hints is None else str(hints), bool(flags & 1),
                    None if platform is None else str(platform), None if mobile is None else str(mobile))
            ua_key, family, agent, verdict, reason, networks, mask = verdict_row
            ip = str(ip)[:64]
            asn, prefix = lookup(ip) if ip else (0, "")
            if verdict == ua.BOT and networks and asn > 0 and asn not in networks:
                # Says it is Googlebot (or similar) but does not come from Google.
                verdict, reason = ua.FAKE, wrong_network
            elif verdict == ua.BROWSER and reason >= 0:
                verdict = ua.FAKE

            site_verdicts = verdicts.get(site)
            if site_verdicts is None:
                site_verdicts = verdicts[site] = [0, 0, 0, 0, 0]
            site_verdicts[verdict] += reqs
            all_verdicts[verdict] += reqs
            if ip:
                hashed = sk.ip_hash(ip)
                site_hashes = hashes.get(site)
                if site_hashes is None:
                    site_hashes = hashes[site] = set()
                site_hashes.add(hashed)
                all_hashes.add(hashed)

                ip_key = (bucket, site, ip)
                tally = self._ip.get(ip_key)
                if tally is None:
                    tally = self._ip[ip_key] = [asn, prefix, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                tally[2] += reqs
                tally[3] += nbytes
                tally[4] += dur
                tally[5] += e4
                tally[6] += e5
                tally[7 + verdict] += reqs
                tally[12] |= mask

                net_key = (bucket, site, prefix)
                tally = self._net.get(net_key)
                if tally is None:
                    tally = self._net[net_key] = [asn, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                tally[1] += reqs
                tally[2] += nbytes
                tally[3] += dur
                tally[4] += e4
                tally[5] += e5
                tally[6 + verdict] += reqs

                number = agent_id(ua_key)
                pair_key = (bucket, site, ip, number, verdict, reason)
                tally = self._pair.get(pair_key)
                if tally is None:
                    tally = self._pair[pair_key] = [asn, prefix, 0, 0, 0, 0, 0]
                    self._names[number] = (ua_key, family, agent)
                tally[2] += reqs
                tally[3] += nbytes
                tally[4] += dur
                tally[5] += e4
                tally[6] += e5

            agent_key = (bucket, site, ua_key, verdict, reason)
            tally = self._ua.get(agent_key)
            if tally is None:
                tally = self._ua[agent_key] = [family, agent, 0, 0, 0, 0, 0]
            tally[2] += reqs
            tally[3] += nbytes
            tally[4] += dur
            tally[5] += e4
            tally[6] += e5

        for row in paths:
            try:
                si, ip, ai, ui, reqs, nbytes, dur, errs = row
                site = site_names[si]
                text = agents[ai][0]
                uri = str(path_names[ui])[:200]
            except (ValueError, TypeError, IndexError):
                continue
            reqs = _n(reqs)
            ip = str(ip)[:64]
            if not reqs or not ip:
                continue
            asn, prefix = lookup(ip)
            number = text_id(uri)
            path_key = (bucket, site, ip, agent_id(ua.key_of(str(text or ""))), number)
            tally = self._path.get(path_key)
            if tally is None:
                tally = self._path[path_key] = [asn, prefix, 0, 0, 0, 0]
                self._uris[number] = uri
            tally[2] += reqs
            tally[3] += _n(nbytes)
            tally[4] += _n(dur)
            tally[5] += _n(errs)

        for row in (packet.get("uris") or [])[:2000]:
            try:
                si, uri, reqs, nbytes, dur, errs = row
                self._add_dim(bucket, site_names[si], "uri", str(uri)[:200], _n(reqs), _n(nbytes), _n(dur), _n(errs))
            except (ValueError, TypeError, IndexError):
                continue
        for host, count in _counts(packet.get("hosts"), 500, 120).items():
            self._add_dim(bucket, "", "host", host, count, 0, 0, 0)
        for row in (packet.get("cc") or [])[:5000]:
            try:
                si, country, count = row
                self._add_dim(bucket, site_names[si], "cc", str(country)[:2], _n(count), 0, 0, 0)
            except (ValueError, TypeError, IndexError):
                continue

        total: dict = {}
        self.conn.execute("BEGIN")
        try:
            for site, stats in sites.items():
                if not isinstance(stats, dict):
                    continue
                site = str(site)[:120]
                delta: dict[str, Any] = {
                    "r": _n(stats.get("r")), "b": _n(stats.get("b")), "ds": _n(stats.get("ds")),
                    "dm": _n(stats.get("dm")), "pk": _n(stats.get("pk")),
                    "dh": [_n(v) for v in (stats.get("dh") or [])[:40]] if isinstance(stats.get("dh"), list) else [],
                    "st": _counts(stats.get("st"), 100, 4),
                    "m": _counts(stats.get("m"), 40, 16),
                    "pr": _counts(stats.get("pr"), 20, 16),
                    "v": verdicts.get(site, [0, 0, 0, 0, 0]),
                }
                # The error classes are also kept as plain numbers, so that the fleet
                # overview can read them without unpacking the whole row.
                delta["e4"] = sum(c for code, c in delta["st"].items() if code[:1] == "4")
                delta["e5"] = sum(c for code, c in delta["st"].items() if code[:1] == "5")
                self._apply(site, start, live, delta, hashes.get(site, ()))
                merge_point(total, delta)
                self._sites[site] = max(self._sites.get(site, 0), start)
            # The machine-wide row. Its peak is the busiest second across all sites,
            # which the client works out; adding up per-site peaks would overstate it.
            total["pk"] = _n(packet.get("pk"))
            if not total.get("v"):
                total["v"] = all_verdicts
            system = packet.get("system")
            if isinstance(system, dict):
                total["sys"] = system_point(system, span)
            self._apply("", start, live, total, all_hashes)
            self.last_seq = seq
            self.conn.execute("INSERT INTO meta (key, value) VALUES ('last_seq', ?) "
                              "ON CONFLICT (key) DO UPDATE SET value=excluded.value", (str(seq),))
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            self._points.clear()        # the cache may now be ahead of the file
            raise
        self.packets += 1
        self._shrink_point_cache()

        summary = {"t": start, "span": span, "kind": kind, "r": total.get("r", 0), "b": total.get("b", 0)}
        if live:
            summary["e5"] = total.get("e5", 0)
            summary["e4"] = total.get("e4", 0)
            summary["u"] = len(all_hashes)
            summary["fake"] = total["v"][ua.FAKE]
            system = total.get("sys")
            if system:
                summary["cpu"] = system["cpu"]
                summary["mem"] = round(100.0 * system["mem"] / system["mem_total"], 2) if system["mem_total"] else 0.0
                summary["load"] = system["l1"]
                summary["rx"] = system["rx"] / system["sp"]
                summary["tx"] = system["tx"] / system["sp"]
            stats = packet.get("stats")
            if isinstance(stats, dict):
                summary["stats"] = {str(k)[:24]: v for k, v in list(stats.items())[:20]
                                    if isinstance(v, (int, float, bool))}
        return summary

    def _add_dim(self, bucket: int, site: str, dim: str, key: str, reqs: int, nbytes: int, dur: int, errs: int):
        entry = (bucket, site, dim, key)
        tally = self._dim.get(entry)
        if tally is None:
            tally = self._dim[entry] = [0, 0, 0, 0]
        tally[0] += reqs
        tally[1] += nbytes
        tally[2] += dur
        tally[3] += errs

    # -- writing the tallies -------------------------------------------------------

    def flush_due(self) -> bool:
        return time.monotonic() - self._last_flush >= float(self.cfg.ingest.flush_interval)

    def flush(self) -> None:
        """Writes the tallies gathered since the last flush to the database."""
        self._last_flush = time.monotonic()
        if not (self._ip or self._net or self._ua or self._dim or self._pair or self._path or self._sites):
            return
        ip, self._ip = self._ip, {}
        net, self._net = self._net, {}
        agents, self._ua = self._ua, {}
        dims, self._dim = self._dim, {}
        pairs, self._pair = self._pair, {}
        names, self._names = self._names, {}
        paths, self._path = self._path, {}
        uris, self._uris = self._uris, {}
        sites, self._sites = self._sites, {}
        conn = self.conn
        conn.execute("BEGIN")
        try:
            # Every tally is written twice: to its 10-minute bucket and to its day.
            for res, size in ((RES_FINE, FINE), (RES_DAY, DAY)):
                conn.executemany(IP_UPSERT, (
                    (res, b // size * size, site, addr, *vals) for (b, site, addr), vals in ip.items()))
                conn.executemany(NET_UPSERT, (
                    (res, b // size * size, site, prefix, *vals) for (b, site, prefix), vals in net.items()))
                conn.executemany(UA_UPSERT, (
                    (res, b // size * size, site, text, verdict, reason, *vals)
                    for (b, site, text, verdict, reason), vals in agents.items()))
                conn.executemany(DIM_UPSERT, (
                    (res, b // size * size, site, dim, key, *vals) for (b, site, dim, key), vals in dims.items()))
                conn.executemany(PAIR_UPSERT, (
                    (res, b // size * size, site, addr, number, verdict, reason, *vals)
                    for (b, site, addr, number, verdict, reason), vals in pairs.items()))
                conn.executemany(PATH_UPSERT, (
                    (res, b // size * size, site, addr, agent, uri, *vals)
                    for (b, site, addr, agent, uri), vals in paths.items()))
            conn.executemany("INSERT OR IGNORE INTO agent_names (agent, ua, family, name) VALUES (?, ?, ?, ?)",
                             ((number, *row) for number, row in names.items()))
            conn.executemany("INSERT OR IGNORE INTO uri_names (uri, text) VALUES (?, ?)", uris.items())
            conn.executemany(
                "INSERT INTO sites (site, first_seen, last_seen) VALUES (?, ?, ?) "
                "ON CONFLICT (site) DO UPDATE SET first_seen=MIN(first_seen, excluded.first_seen), "
                "last_seen=MAX(last_seen, excluded.last_seen)",
                ((site, seen, seen) for site, seen in sites.items()))
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        for table in (ip, net, agents, dims):
            for key in table:
                self._dirty.add((RES_FINE, key[0]))
                self._dirty.add((RES_DAY, key[0] // DAY * DAY))

    # -- housekeeping --------------------------------------------------------------

    def maintain(self, now: float) -> None:
        """Trims closed buckets and forgets what is past its retention."""
        if self.flush_due():
            self.flush()
        tables = self.cfg.tables
        trim_days = now - self._last_day_trim >= 3600
        for res, bucket in sorted(self._dirty):
            if res == RES_FINE:
                if bucket + FINE > now - 90:
                    continue            # still filling (with a little grace for stragglers)
                self._trim(res, bucket, int(tables.keep_ips_per_bucket), int(tables.keep_ips_per_site),
                           int(tables.keep_nets_per_site), int(tables.keep_agents_per_site),
                           int(tables.keep_dims_per_site), int(tables.keep_pairs_per_bucket),
                           int(tables.keep_paths_per_bucket))
            else:
                if bucket + DAY > now and not trim_days:
                    continue            # today: trimmed once an hour, not every minute
                self._trim(res, bucket, int(tables.keep_ips_per_day), int(tables.keep_ips_per_site) * 4,
                           int(tables.keep_nets_per_site) * 4, int(tables.keep_agents_per_site) * 2,
                           int(tables.keep_dims_per_site) * 2, int(tables.keep_pairs_per_day),
                           int(tables.keep_paths_per_day))
            self._dirty.discard((res, bucket))
        if trim_days:
            self._last_day_trim = now
        if now - self._last_prune >= 600:
            self._last_prune = now
            self.prune(now)

    def _trim(self, res: int, bucket: int, ips: int, ips_site: int, nets: int, agents: int, dims: int,
              pairs: int, paths: int) -> None:
        conn = self.conn
        args = {"res": res, "bucket": bucket}
        conn.execute("BEGIN")
        try:
            # Before addresses are dropped, note how many each prefix had.
            conn.execute("""
                UPDATE net_stats SET ips = MAX(ips, (
                    SELECT COUNT(*) FROM ip_stats i
                    WHERE i.res=net_stats.res AND i.bucket=net_stats.bucket
                      AND i.site=net_stats.site AND i.prefix=net_stats.prefix))
                WHERE res=:res AND bucket=:bucket""", args)
            # Addresses: keep the busiest across the machine (by requests, by bytes and
            # by faked requests), plus the busiest few of every site.
            conn.execute("""
                WITH tot AS (
                    SELECT ip, SUM(reqs) r, SUM(bytes) b, SUM(fake) f FROM ip_stats
                    WHERE res=:res AND bucket=:bucket GROUP BY ip),
                ranked AS (
                    SELECT ip, f, ROW_NUMBER() OVER (ORDER BY r DESC) by_r,
                           ROW_NUMBER() OVER (ORDER BY b DESC) by_b,
                           ROW_NUMBER() OVER (ORDER BY f DESC) by_f FROM tot),
                keep_ip AS (
                    SELECT ip FROM ranked WHERE by_r<=:n OR by_b<=:n/4 OR (by_f<=:n/4 AND f>0)),
                keep_row AS (
                    SELECT rid FROM (
                        SELECT rowid rid, ROW_NUMBER() OVER (PARTITION BY site ORDER BY reqs DESC) pos
                        FROM ip_stats WHERE res=:res AND bucket=:bucket) WHERE pos<=:m)
                DELETE FROM ip_stats WHERE res=:res AND bucket=:bucket
                    AND ip NOT IN (SELECT ip FROM keep_ip) AND rowid NOT IN (SELECT rid FROM keep_row)""",
                         {**args, "n": ips, "m": ips_site})
            conn.execute("""
                DELETE FROM net_stats WHERE res=:res AND bucket=:bucket AND rowid NOT IN (
                    SELECT rid FROM (
                        SELECT rowid rid, fake,
                               ROW_NUMBER() OVER (PARTITION BY site ORDER BY reqs DESC) by_r,
                               ROW_NUMBER() OVER (PARTITION BY site ORDER BY bytes DESC) by_b,
                               ROW_NUMBER() OVER (PARTITION BY site ORDER BY fake DESC) by_f
                        FROM net_stats WHERE res=:res AND bucket=:bucket)
                    WHERE by_r<=:n OR by_b<=:n/4 OR (by_f<=:n/4 AND fake>0))""", {**args, "n": nets})
            conn.execute("""
                DELETE FROM ua_stats WHERE res=:res AND bucket=:bucket AND rowid NOT IN (
                    SELECT rid FROM (
                        SELECT rowid rid, ROW_NUMBER() OVER (PARTITION BY site ORDER BY reqs DESC) by_r,
                               ROW_NUMBER() OVER (PARTITION BY site, verdict ORDER BY reqs DESC) by_v
                        FROM ua_stats WHERE res=:res AND bucket=:bucket)
                    WHERE by_r<=:n OR by_v<=:n/3)""", {**args, "n": agents})
            conn.execute("""
                DELETE FROM dim_stats WHERE res=:res AND bucket=:bucket AND rowid NOT IN (
                    SELECT rid FROM (
                        SELECT rowid rid, ROW_NUMBER() OVER (PARTITION BY site, dim ORDER BY reqs DESC) by_r,
                               ROW_NUMBER() OVER (PARTITION BY site, dim ORDER BY dur DESC) by_d
                        FROM dim_stats WHERE res=:res AND bucket=:bucket)
                    WHERE by_r<=:n OR by_d<=:n/4)""", {**args, "n": dims})
            # Pairs go last, because what is kept depends on what survived above: the
            # busiest pairs of the bucket, and the leading few of every address and of
            # every user agent that is still in the lists.
            conn.execute("""
                DELETE FROM pair_stats WHERE res=:res AND bucket=:bucket AND rowid NOT IN (
                    SELECT rid FROM (
                        SELECT rowid rid, ip, agent, ROW_NUMBER() OVER (ORDER BY reqs DESC) by_r,
                               ROW_NUMBER() OVER (PARTITION BY ip ORDER BY reqs DESC) by_ip,
                               ROW_NUMBER() OVER (PARTITION BY agent ORDER BY reqs DESC) by_agent
                        FROM pair_stats WHERE res=:res AND bucket=:bucket)
                    WHERE by_r<=:n
                       OR (by_ip<=:k AND ip IN (SELECT ip FROM ip_stats WHERE res=:res AND bucket=:bucket))
                       OR (by_agent<=:k AND agent IN (
                               SELECT agent_id(ua) FROM ua_stats WHERE res=:res AND bucket=:bucket)))""",
                         {**args, "n": pairs, "k": PAIRS_PER_MEMBER})
            # Paths: the busiest rows of the bucket, and the path every address that
            # is still in the address list asked for most.
            conn.execute("""
                DELETE FROM path_stats WHERE res=:res AND bucket=:bucket AND rowid NOT IN (
                    SELECT rid FROM (
                        SELECT rowid rid, ip, ROW_NUMBER() OVER (ORDER BY reqs DESC) by_r,
                               ROW_NUMBER() OVER (PARTITION BY ip ORDER BY reqs DESC) by_ip
                        FROM path_stats WHERE res=:res AND bucket=:bucket)
                    WHERE by_r<=:n
                       OR (by_ip=1 AND ip IN (SELECT ip FROM ip_stats WHERE res=:res AND bucket=:bucket)))""",
                         {**args, "n": paths})
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def prune(self, now: float) -> None:
        keep = self.cfg.retention
        raw_before = int(now - float(keep.raw_hours) * 3600)
        minute_before = int(now - float(keep.minute_hours) * 3600)
        ten_before = int(now - float(keep.days) * DAY)
        conn = self.conn
        conn.execute("BEGIN")
        try:
            conn.execute("DELETE FROM points WHERE tier=? AND ts<?", (TIER_RAW, raw_before))
            conn.execute("DELETE FROM points WHERE tier=? AND ts<?", (TIER_MINUTE, minute_before))
            conn.execute("DELETE FROM points WHERE tier=? AND ts<?", (TIER_TEN, ten_before))
            for table in ("ip_stats", "net_stats", "ua_stats", "dim_stats", "pair_stats", "path_stats"):
                conn.execute(f"DELETE FROM {table} WHERE res=? AND bucket<?", (RES_FINE, minute_before - FINE))
                conn.execute(f"DELETE FROM {table} WHERE res=? AND bucket<?", (RES_DAY, ten_before - DAY))
            conn.execute("DELETE FROM findings WHERE active=0 AND last_seen<?",
                         (int(now - float(keep.findings_days) * DAY),))
            conn.execute("DELETE FROM sites WHERE last_seen<?", (ten_before,))
            if now - self._last_name_prune >= 3600:
                # The text of user agents no pair refers to any more.
                self._last_name_prune = now
                conn.execute("DELETE FROM agent_names WHERE agent NOT IN (SELECT agent FROM pair_stats)")
                conn.execute("DELETE FROM uri_names WHERE uri NOT IN (SELECT uri FROM path_stats)")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._points = {key: value for key, value in self._points.items() if key[2] >= raw_before}

    def close(self) -> None:
        try:
            self.flush()
        except sqlite3.Error:
            log.exception("could not flush %s on close", self.path)
        try:
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        self.conn.close()
