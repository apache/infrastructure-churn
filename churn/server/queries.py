"""The reading side: turning stored rows into what the dashboard draws.

Everything here runs on a thread pool, never on the web server's event loop, and
opens its own read-only connection. A client's database is being written to by its
ingest worker at the same time; SQLite's write-ahead log lets both carry on without
waiting for each other.

Results for the slower questions are cached for a few seconds, so several admins
looking at the same page do not each pay for it.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import sqlite3
import threading
import time
from typing import Any, NamedTuple

from .. import wire
from . import sketch as sk
from . import store as st
from . import useragents as ua
from .asn import address_block

# range key -> (seconds covered, tier of the points used, resolution of the top lists)
RANGES = {
    "15m": (900, st.TIER_RAW, st.RES_FINE),
    "1h": (3600, st.TIER_RAW, st.RES_FINE),
    "6h": (6 * 3600, st.TIER_MINUTE, st.RES_FINE),
    "24h": (24 * 3600, st.TIER_MINUTE, st.RES_FINE),
    "7d": (7 * 86400, st.TIER_TEN, st.RES_DAY),
    "30d": (30 * 86400, st.TIER_TEN, st.RES_DAY),
}
DEFAULT_RANGE = "1h"
VERDICT_KEYS = ua.VERDICTS      # browser, bot, tool, fake, other

_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="churn-query")


class _BitOr:
    """SQLite has no bitwise-OR aggregate; the distinct-user-agent sketches need one."""

    def __init__(self):
        self.value = 0

    def step(self, value):
        if value:
            self.value |= value

    def finalize(self):
        return self.value


def connect(path: str) -> sqlite3.Connection | None:
    if not os.path.isfile(path):
        return None
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10, check_same_thread=False)
    conn.create_aggregate("bit_or", 1, _BitOr)
    conn.create_function("addr_block", 1, address_block, deterministic=True)
    return conn


class Cache:
    """A small time-limited cache, safe to use from several threads."""

    def __init__(self, max_entries: int = 500):
        self.max = max_entries
        self.lock = threading.Lock()
        self.entries: dict = {}

    def get(self, key, ttl: float, build):
        now = time.monotonic()
        with self.lock:
            hit = self.entries.get(key)
            if hit is not None and now - hit[0] < ttl:
                return hit[1]
        value = build()
        with self.lock:
            if len(self.entries) >= self.max:
                self.entries = {k: v for k, v in self.entries.items() if now - v[0] < 300}
                if len(self.entries) >= self.max:
                    self.entries.clear()
            self.entries[key] = (now, value)
        return value


cache = Cache()


def ttl_for(range_key: str) -> float:
    tier = RANGES[range_key][1]
    return {st.TIER_RAW: 4.0, st.TIER_MINUTE: 20.0, st.TIER_TEN: 120.0}[tier]


# ----------------------------------------------------------------------------------
# Time series
# ----------------------------------------------------------------------------------


def _round(value, digits=2):
    return None if value is None else round(value, digits)


def series(path: str, site: str, range_key: str, now: float, interval: int = 5) -> dict:
    """Everything the charts need for one client and one site ('' is the whole machine)."""
    seconds, tier, _res = RANGES[range_key]
    step = interval if tier == st.TIER_RAW else st.TIER_STEP[tier]
    since = int(now - seconds) // step * step
    out = _empty_series(range_key, tier, step, since, now)
    conn = connect(path)
    if conn is None:
        return out
    try:
        rows = conn.execute("SELECT ts, data FROM points WHERE tier=? AND site=? AND ts>=? ORDER BY ts",
                            (tier, site, since)).fetchall()
        unique = sk.Sketch()
        if tier == st.TIER_RAW:
            # The 5-second rows only carry a count. For "unique clients over the whole
            # range" the 1-minute rows, which carry mergeable sketches, are used.
            for (data,) in conn.execute(
                    "SELECT json_extract(data, '$.u') FROM points WHERE tier=? AND site=? AND ts>=?",
                    (st.TIER_MINUTE, site, since - 60)):
                if data:
                    unique.merge(sk.Sketch.load(json.loads(data) if data[:1] == "[" else data))
    finally:
        conn.close()

    total: dict = {}
    t = out["t"]
    cols = out["series"]
    system = out["system"]
    cores = out["cores"]
    for ts, raw in rows:
        data = json.loads(raw)
        span = float(step)
        sysd = data.get("sys")
        if tier == st.TIER_RAW and sysd and sysd.get("sp"):
            span = max(1.0, sysd["sp"])
        elif now - ts < step:
            span = max(1.0, now - ts)      # the row still filling up: divide by what has passed
        requests = data.get("r", 0)
        t.append(ts)
        cols["rps"].append(round(requests / span, 3))
        cols["bps"].append(round(data.get("b", 0) / span, 1))
        status = data.get("st") or {}
        classes = [0, 0, 0, 0, 0, 0]
        for code, count in status.items():
            digit = ord(code[0]) - 48 if code else 0
            classes[digit if 1 <= digit <= 5 else 0] += count
        cols["s2"].append(round(classes[2] / span, 3))
        cols["s3"].append(round(classes[3] / span, 3))
        cols["s4"].append(round(classes[4] / span, 3))
        cols["s5"].append(round(classes[5] / span, 3))
        hist = data.get("dh") or []
        cols["avg_ms"].append(_round(data.get("ds", 0) / requests / 1000.0) if requests else None)
        for name, fraction in (("p50_ms", 0.5), ("p95_ms", 0.95), ("p99_ms", 0.99)):
            value = wire.hist_percentile(hist, fraction)
            cols[name].append(_round(value / 1000.0) if value is not None else None)
        cols["peak_rps"].append(data.get("pk", 0))
        stored = data.get("u")
        if tier == st.TIER_RAW:
            cols["unique"].append(stored or 0)
        else:
            sketch = sk.Sketch.load(stored)
            unique.merge(sketch)
            cols["unique"].append(sketch.count())
        verdicts = data.get("v") or [0, 0, 0, 0, 0]
        for index, name in enumerate(VERDICT_KEYS):
            cols["v_" + name].append(round(verdicts[index] / span, 3))
        if sysd and sysd.get("n"):
            n = sysd["n"]
            sp = max(1.0, sysd.get("sp", span))
            system["t"].append(ts)
            system["cpu"].append(round(sysd.get("cpu", 0) / n, 2))
            system["cpu_max"].append(round(sysd.get("cpu_max", 0), 2))
            for name in ("user", "system", "iowait", "steal"):
                system[name].append(round(sysd.get(name, 0) / n, 2))
            mem_total = sysd.get("mem_total") or 0
            system["mem_used"].append(int(sysd.get("mem", 0) / n))
            system["mem_cached"].append(int(sysd.get("cached", 0) / n))
            system["mem_pct"].append(round(100.0 * sysd.get("mem", 0) / n / mem_total, 2) if mem_total else None)
            system["swap_used"].append(int(sysd.get("swap", 0) / n))
            system["load1"].append(round(sysd.get("l1", 0) / n, 2))
            system["load5"].append(round(sysd.get("l5", 0) / n, 2))
            system["load15"].append(round(sysd.get("l15", 0) / n, 2))
            system["rx"].append(round(sysd.get("rx", 0) / sp, 1))
            system["tx"].append(round(sysd.get("tx", 0) / sp, 1))
            system["disk_read"].append(round(sysd.get("dr", 0) / sp, 1))
            system["disk_write"].append(round(sysd.get("dw", 0) / sp, 1))
            system["apache_procs"].append(round(sysd.get("ap_n", 0) / n, 1))
            system["apache_cpu"].append(round(sysd.get("ap_cpu", 0) / n, 3))
            system["apache_rss"].append(int(sysd.get("ap_rss", 0) / n))
            cores.append([round(v / n, 1) for v in sysd.get("cores", [])])
            system["mem_total"] = mem_total
            system["swap_total"] = sysd.get("swap_total", 0)
            system["ncpu"] = sysd.get("ncpu", 0)
            system["uptime"] = sysd.get("uptime", 0)
        data.pop("u", None)
        st.merge_point(total, data)

    requests = total.get("r", 0)
    hist = total.get("dh") or []
    status = total.get("st") or {}
    covered = max(1.0, min(seconds, now - (t[0] if t else now)))
    out["totals"] = {
        "requests": requests,
        "bytes": total.get("b", 0),
        "avg_rps": round(requests / covered, 3),
        "avg_ms": _round(total.get("ds", 0) / requests / 1000.0) if requests else None,
        "p50_ms": _ms(hist, 0.5), "p95_ms": _ms(hist, 0.95), "p99_ms": _ms(hist, 0.99),
        "max_ms": _round(total.get("dm", 0) / 1000.0),
        "peak_rps": total.get("pk", 0),
        "unique": unique.count(),
        "errors_4xx": sum(c for code, c in status.items() if code[:1] == "4"),
        "errors_5xx": sum(c for code, c in status.items() if code[:1] == "5"),
        "status": dict(sorted(status.items())),
        "methods": total.get("m") or {},
        "protocols": total.get("pr") or {},
        "verdicts": dict(zip(VERDICT_KEYS, total.get("v") or [0, 0, 0, 0, 0])),
        "histogram": hist,
    }
    return out


def _ms(hist, fraction):
    value = wire.hist_percentile(hist, fraction)
    return _round(value / 1000.0) if value is not None else None


def _empty_series(range_key: str, tier: int, step: int, since: int, now: float) -> dict:
    names = ["rps", "bps", "s2", "s3", "s4", "s5", "avg_ms", "p50_ms", "p95_ms", "p99_ms", "peak_rps", "unique"]
    names += ["v_" + name for name in VERDICT_KEYS]
    system = ["t", "cpu", "cpu_max", "user", "system", "iowait", "steal", "mem_used", "mem_cached", "mem_pct",
              "swap_used", "load1", "load5", "load15", "rx", "tx", "disk_read", "disk_write",
              "apache_procs", "apache_cpu", "apache_rss"]
    return {
        "range": range_key, "tier": tier, "step": step, "from": since, "to": int(now),
        "t": [], "series": {name: [] for name in names},
        "system": {name: [] for name in system}, "cores": [],
        "totals": None,
        "histogram_edges_ms": [round(wire.hist_upper_us(i) / 1000.0, 3) for i in range(wire.HIST_BUCKETS)],
    }


_FLEET_SQL = """
SELECT ts, json_extract(data, '$.r'), json_extract(data, '$.b'), json_extract(data, '$.e4'),
       json_extract(data, '$.e5'), json_extract(data, '$.sys.cpu'), json_extract(data, '$.sys.n'),
       json_extract(data, '$.sys.mem'), json_extract(data, '$.sys.mem_total')
FROM points WHERE tier=? AND site='' AND ts>=? ORDER BY ts"""


def _fleet_rows(path: str, tier: int, since: int) -> list:
    conn = connect(path)
    if conn is None:
        return []
    try:
        return conn.execute(_FLEET_SQL, (tier, since)).fetchall()
    finally:
        conn.close()


def fleet_series(clients: list[tuple[str, str, str]], range_key: str, now: float, interval: int = 5) -> dict:
    """Request and load figures for every machine at once.

    clients is a list of (client id, display name, database path). Only a handful of
    numbers are pulled from each row, by SQLite itself, which keeps this quick even
    with a hundred machines and a month of history.
    """
    seconds, tier, _res = RANGES[range_key]
    step = interval if tier == st.TIER_RAW else st.TIER_STEP[tier]
    since = int(now - seconds) // step * step
    results = list(_pool.map(lambda c: _fleet_rows(c[2], tier, since), clients))
    stamps = sorted({row[0] for rows in results for row in rows})
    position = {ts: i for i, ts in enumerate(stamps)}
    size = len(stamps)
    total_r = [0.0] * size
    total_b = [0.0] * size
    total_e4 = [0.0] * size
    total_e5 = [0.0] * size
    per_client = []
    for (client_id, name, _path), rows in zip(clients, results):
        rps: list = [None] * size
        cpu: list = [None] * size
        mem: list = [None] * size
        requests = 0
        for ts, r, b, e4, e5, cpu_sum, n, mem_sum, mem_total in rows:
            i = position[ts]
            span = float(step) if now - ts >= step else max(1.0, now - ts)
            r = r or 0
            requests += r
            rps[i] = round(r / span, 3)
            total_r[i] += r / span
            total_b[i] += (b or 0) / span
            total_e4[i] += (e4 or 0) / span
            total_e5[i] += (e5 or 0) / span
            if n:
                cpu[i] = round(cpu_sum / n, 2)
                if mem_total:
                    mem[i] = round(100.0 * mem_sum / n / mem_total, 2)
        per_client.append({"id": client_id, "name": name, "requests": requests, "rps": rps, "cpu": cpu, "mem": mem})
    return {
        "range": range_key, "tier": tier, "step": step, "from": since, "to": int(now), "t": stamps,
        "series": {
            "rps": [round(v, 3) for v in total_r], "bps": [round(v, 1) for v in total_b],
            "s4": [round(v, 3) for v in total_e4], "s5": [round(v, 3) for v in total_e5],
        },
        "clients": per_client,
    }


# ----------------------------------------------------------------------------------
# Top lists
# ----------------------------------------------------------------------------------


def _rows(conn, sql: str, args: tuple) -> list[dict]:
    cursor = conn.execute(sql, args)
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, row)) for row in cursor]


def _scope(site: str, range_key: str, now: float) -> tuple[int, str, tuple]:
    """Which stored buckets a range covers: (start, WHERE clause, its arguments)."""
    seconds, _tier, res = RANGES[range_key]
    size = st.FINE if res == st.RES_FINE else st.DAY
    since = int(now - seconds) // size * size
    if res == st.RES_DAY:
        since += size          # "7 days" is today and the six days before it
    where = "res=? AND bucket>=?"
    args: tuple = (res, since)
    if site:
        where += " AND site=?"
        args += (site,)
    return since, where, args


def raw_tables(path: str, site: str, range_key: str, now: float, limit: int) -> dict:
    """The top lists for one client, as plain rows that can be added to another client's.

    Where requests come from is not in here: those lists can be sorted in several
    ways and are asked for one at a time, see origins() further down.
    """
    since, where, args = _scope(site, range_key, now)
    empty: dict[str, Any] = {
        "since": since, "agents": [], "ua_strings": [], "ua_fake": [], "reasons": [], "verdicts": [],
        "uris": [], "uris_slow": [], "hosts": [], "countries": [],
    }
    conn = connect(path)
    if conn is None:
        return empty
    try:
        out = dict(empty)
        out["agents"] = _rows(conn, f"SELECT agent, MAX(family) family, verdict, SUM(reqs) reqs, SUM(bytes) bytes "
                                    f"FROM ua_stats WHERE {where} GROUP BY agent, verdict ORDER BY reqs DESC LIMIT ?",
                              args + (limit,))
        ua_sql = (f"SELECT ua, verdict, reason, MAX(agent) agent, SUM(reqs) reqs, SUM(bytes) bytes "
                  f"FROM ua_stats WHERE {where} ")
        out["ua_strings"] = _rows(conn, ua_sql + "GROUP BY ua, verdict, reason ORDER BY reqs DESC LIMIT ?",
                                  args + (limit,))
        out["ua_fake"] = _rows(conn, ua_sql + f"AND verdict={ua.FAKE} GROUP BY ua, verdict, reason "
                                              "ORDER BY reqs DESC LIMIT ?", args + (limit,))
        out["reasons"] = _rows(conn, f"SELECT reason, SUM(reqs) reqs FROM ua_stats WHERE {where} "
                                     f"AND verdict={ua.FAKE} GROUP BY reason ORDER BY reqs DESC", args)
        out["verdicts"] = _rows(conn, f"SELECT verdict, SUM(reqs) reqs, SUM(bytes) bytes FROM ua_stats "
                                      f"WHERE {where} GROUP BY verdict", args)
        dim_sql = (f"SELECT key, SUM(reqs) reqs, SUM(bytes) bytes, SUM(dur) dur, SUM(errs) errs "
                   f"FROM dim_stats WHERE {where} AND dim=? GROUP BY key ")
        out["uris"] = _rows(conn, dim_sql + "ORDER BY reqs DESC LIMIT ?", args + ("uri", limit))
        out["uris_slow"] = _rows(conn, dim_sql + "HAVING SUM(reqs)>=5 ORDER BY SUM(dur)*1.0/SUM(reqs) DESC LIMIT ?",
                                 args + ("uri", limit))
        out["countries"] = _rows(conn, dim_sql + "ORDER BY reqs DESC LIMIT ?", args + ("cc", limit))
        # Host headers are recorded for the machine as a whole, not per site.
        out["hosts"] = _rows(conn, "SELECT key, SUM(reqs) reqs FROM dim_stats WHERE res=? AND bucket>=? "
                                   "AND dim='host' GROUP BY key ORDER BY reqs DESC LIMIT ?", args[:2] + (limit,))
        return out
    finally:
        conn.close()


_MERGE_KEYS = {
    "agents": ("agent", "verdict"), "ua_strings": ("ua", "verdict", "reason"),
    "ua_fake": ("ua", "verdict", "reason"), "reasons": ("reason",), "verdicts": ("verdict",),
    "uris": ("key",), "uris_slow": ("key",), "hosts": ("key",), "countries": ("key",),
}
_KEEP_FIRST = {"family", "agent", "ua", "key", "verdict", "reason"}


def merge_tables(parts: list[dict]) -> dict:
    """Adds the top lists of several clients together."""
    merged: dict = {"since": min((p["since"] for p in parts), default=0)}
    for name, keys in _MERGE_KEYS.items():
        combined: dict[tuple, dict] = {}
        for part in parts:
            for row in part.get(name, []):
                ident = tuple(row[k] for k in keys)
                have = combined.get(ident)
                if have is None:
                    combined[ident] = dict(row)
                    continue
                for field, value in row.items():
                    if field in _KEEP_FIRST or value is None:
                        continue
                    have[field] = (have.get(field) or 0) + value
        rows = list(combined.values())
        if name == "uris_slow":
            rows.sort(key=lambda r: r["dur"] / max(1, r["reqs"]), reverse=True)
        else:
            rows.sort(key=lambda r: r.get("reqs") or 0, reverse=True)
        merged[name] = rows
    return merged


def finish_tables(raw: dict, top_n: int) -> dict:
    """Trims the lists to size and adds the names and labels people want to read."""
    out: dict = {"since": raw["since"]}
    out["agents"] = [dict(row, verdict=VERDICT_KEYS[row["verdict"]]) for row in raw["agents"][:top_n]]
    for name in ("ua_strings", "ua_fake"):
        rows = []
        for row in raw[name][:top_n]:
            row = dict(row, verdict=VERDICT_KEYS[row["verdict"]])
            reason = row.pop("reason")
            row["reason"] = ua.REASONS[reason][1] if 0 <= reason < len(ua.REASONS) else ""
            rows.append(row)
        out[name] = rows
    out["reasons"] = [
        {"code": ua.REASONS[row["reason"]][0], "label": ua.REASONS[row["reason"]][1],
         "explanation": ua.REASONS[row["reason"]][2], "reqs": row["reqs"]}
        for row in raw["reasons"] if 0 <= row["reason"] < len(ua.REASONS)]
    out["verdicts"] = {VERDICT_KEYS[row["verdict"]]: {"reqs": row["reqs"], "bytes": row["bytes"]}
                       for row in raw["verdicts"]}
    for name in ("uris", "uris_slow"):
        out[name] = [{"uri": row["key"], "reqs": row["reqs"], "bytes": row["bytes"], "errs": row["errs"],
                      "avg_ms": round(row["dur"] / max(1, row["reqs"]) / 1000.0, 2)} for row in raw[name][:top_n]]
    out["hosts"] = [{"host": row["key"], "reqs": row["reqs"]} for row in raw["hosts"][:top_n]]
    out["countries"] = [{"country": row["key"], "reqs": row["reqs"]} for row in raw["countries"][:top_n]]
    return out


def tables(paths: list[str], site: str, range_key: str, now: float, top_n: int) -> dict:
    """Top lists for one client, or for several added together."""
    if len(paths) == 1:
        raw = raw_tables(paths[0], site, range_key, now, top_n)
    else:
        # Ask each machine for a longer list than is shown, so that something that is
        # middling everywhere but large in total still makes the combined list.
        parts = list(_pool.map(lambda p: raw_tables(p, site, range_key, now, top_n * 8), paths))
        raw = merge_tables(parts) if parts else raw_tables("", site, range_key, now, top_n)
    return finish_tables(raw, top_n)


# ----------------------------------------------------------------------------------
# Looking at one origin or one user agent only
# ----------------------------------------------------------------------------------
#
# The dashboard can zoom in on a single network, prefix, block of addresses, address
# or user agent. That is a Focus: what kind of thing, and which one. It narrows the
# origin lists further down, and focus_activity() at the end of this file draws up
# everything else there is to say about it.

FOCUS_KINDS = ("asn", "prefix", "block", "ip", "agent", "ua")
AGENT_KINDS = ("agent", "ua")       # "agent" is a family and version, "ua" one exact string


class Focus(NamedTuple):
    kind: str
    key: Any

    @property
    def text(self) -> str:
        return f"{self.kind}:{self.key}"


def parse_focus(text: str | None) -> Focus | None:
    """Reads "kind:key" as the dashboard sends it. Raises ValueError for anything else."""
    if not text:
        return None
    kind, colon, key = text.partition(":")
    if not colon or kind not in FOCUS_KINDS:
        raise ValueError("unknown kind of filter")
    if kind == "asn":
        number = int(key)
        if not -1 <= number < 2 ** 32:
            raise ValueError("no such AS number")
        return Focus(kind, number)
    if kind in ("prefix", "block"):
        if key != "invalid":
            ipaddress.ip_network(key, strict=False)
    elif kind == "ip":
        if not key or len(key) > 64:
            raise ValueError("not an address")
    elif len(key) > 300 or (kind == "agent" and not key):
        raise ValueError("not a user agent")
    return Focus(kind, key)


def _focus_cond(focus: Focus, table: str) -> tuple[str, tuple]:
    """The condition that picks the focus out of one of the tally tables."""
    if focus.kind in AGENT_KINDS:
        if table == "ua_stats":
            return f"{focus.kind}=?", (focus.key,)
        if focus.kind == "ua":
            return "agent=?", (st.agent_id(focus.key),)
        return "agent IN (SELECT agent FROM agent_names WHERE name=?)", (focus.key,)
    if focus.kind == "block":
        return "addr_block(ip)=?", (focus.key,)
    return f"{focus.kind}=?", (focus.key,)


def _focus_home(focus: Focus) -> str:
    """The table that knows the most about a focus: the one its totals are read from."""
    if focus.kind in AGENT_KINDS:
        return "ua_stats"
    return "net_stats" if focus.kind in ("asn", "prefix") else "ip_stats"


# ----------------------------------------------------------------------------------
# Where requests come from
# ----------------------------------------------------------------------------------
#
# Four lists: networks (autonomous systems), announced prefixes, single addresses,
# and addresses grouped into small blocks. Each can be put in order by requests,
# by bytes, by the share of error responses, or by who is behind the requests.

ORIGIN_LEVELS = ("asns", "prefixes", "ips", "blocks")
ORIGIN_SORTS = ("reqs", "bytes", "errors", "types")

# What one request is worth when origins are ranked by client type. An origin's score
# is the average over its requests, so it runs from +1.0 (nothing but real browsers)
# down to -1.0 (nothing but faked user agents). "Other" is the handful of requests
# with no usable user agent; like tools, they count neither for nor against.
TYPE_WEIGHTS = {"browser": 1.0, "tool": 0.0, "bot": -0.5, "fake": -1.0, "other": 0.0}

# The two orders that are ratios (errors, client types) say little about an origin
# that sent three requests: one 404 and it tops the list at 100 %. Origins with fewer
# requests than this are left out of those two orders.
RATIO_FLOOR = 10
RATIO_SORTS = ("errors", "types")

_ORIGIN_FIELDS = ("reqs", "bytes", "dur", "e4", "e5", "browser", "bot", "tool", "fake", "other")
_ORIGIN_SUMS = ", ".join(f"SUM({name}) {name}" for name in _ORIGIN_FIELDS)
_ORIGIN_KEY = {"asns": "asn", "prefixes": "prefix", "ips": "ip", "blocks": "block"}
_ORIGIN_BASE = {
    "asns": "SELECT asn, {sums}, COUNT(DISTINCT prefix) prefixes, SUM(ips) ips FROM ("
            "SELECT asn, prefix, {sums}, MAX(ips) ips FROM net_stats WHERE {where} GROUP BY asn, prefix) "
            "GROUP BY asn",
    "prefixes": "SELECT prefix, MAX(asn) asn, {sums}, MAX(ips) ips FROM net_stats WHERE {where} GROUP BY prefix",
    "ips": "SELECT ip, MAX(asn) asn, MAX(prefix) prefix, {sums}, bit_or(uas) uas "
           "FROM ip_stats WHERE {where} GROUP BY ip",
    "blocks": "SELECT addr_block(ip) block, MAX(asn) asn, {sums}, bit_or(uas) uas, COUNT(DISTINCT ip) ips "
              "FROM ip_stats WHERE {where} GROUP BY addr_block(ip)",
}
# The same four lists for one user agent: who sent it. These come from the pairs,
# where the kind of client is a column of its own instead of five counters.
_PAIR_SUMS = (", ".join(f"SUM({name}) {name}" for name in ("reqs", "bytes", "dur", "e4", "e5")) + ", "
              + ", ".join(f"SUM(CASE WHEN verdict={index} THEN reqs ELSE 0 END) {name}"
                          for index, name in enumerate(VERDICT_KEYS)))
_PAIR_BASE = {
    "asns": "SELECT asn, {sums}, COUNT(DISTINCT prefix) prefixes, COUNT(DISTINCT ip) ips "
            "FROM pair_stats WHERE {where} GROUP BY asn",
    "prefixes": "SELECT prefix, MAX(asn) asn, {sums}, COUNT(DISTINCT ip) ips FROM pair_stats WHERE {where} "
                "GROUP BY prefix",
    "ips": "SELECT ip, MAX(asn) asn, MAX(prefix) prefix, {sums} FROM pair_stats WHERE {where} GROUP BY ip",
    "blocks": "SELECT addr_block(ip) block, MAX(asn) asn, {sums}, COUNT(DISTINCT ip) ips "
              "FROM pair_stats WHERE {where} GROUP BY addr_block(ip)",
}
_ORIGIN_TABLE = {"asns": "net_stats", "prefixes": "net_stats", "ips": "ip_stats", "blocks": "ip_stats"}
_SCORE_SQL = "(" + " + ".join(f"{name}*{weight}" for name, weight in TYPE_WEIGHTS.items() if weight) + ")/MAX(1, reqs)"
_ORDER_SQL = {"reqs": "reqs", "bytes": "bytes", "errors": "(e4 + e5)*1.0/MAX(1, reqs)", "types": _SCORE_SQL}
# What a list is counted in, for the lists where the fleet view has to count members
# across machines: the prefixes of a network, the addresses of a block.
_MEMBERS_SQL = {
    "asns": "SELECT DISTINCT asn, prefix FROM {table} WHERE {where} AND asn IN ({marks})",
    "blocks": "SELECT DISTINCT addr_block(ip), ip FROM {table} WHERE {where} AND addr_block(ip) IN ({marks})",
}
_MEMBER_COUNT = {"asns": "prefixes", "blocks": "ips"}


def type_score(row: dict) -> float:
    """Where an origin sits between all browsers (+1.0) and all faked agents (-1.0)."""
    return sum(weight * (row.get(name) or 0) for name, weight in TYPE_WEIGHTS.items()) / max(1, row["reqs"])


def _sort_value(row: dict, sort: str) -> float:
    if sort == "errors":
        return (row["e4"] + row["e5"]) / max(1, row["reqs"])
    if sort == "types":
        return type_score(row)
    return row[sort]


def _rank(rows: list[dict], key: str, sort: str, descending: bool) -> list[dict]:
    """The same order the SQL below gives: by the chosen figure, then busiest first."""
    sign = -1 if descending else 1
    return sorted(rows, key=lambda row: (sign * _sort_value(row, sort), -row["reqs"], row[key]))


def _origin_scope(site: str, range_key: str, now: float, level: str,
                  focus: Focus | None) -> tuple[int, str, tuple, bool] | None:
    """_scope() for an origin list, narrowed to a focus: (start, WHERE, arguments, from the pairs?).

    None when the list has nothing to say about the focus: a single address has no
    list of networks.
    """
    since, where, args = _scope(site, range_key, now)
    if focus is None:
        return since, where, args, False
    pairs = focus.kind in AGENT_KINDS
    table = "pair_stats" if pairs else _ORIGIN_TABLE[level]
    if table == "net_stats" and focus.kind in ("ip", "block"):
        return None
    cond, more = _focus_cond(focus, table)
    return since, f"{where} AND {cond}", args + more, pairs


def _origin_query(conn, where: str, args: tuple, level: str, sort: str, descending: bool, limit: int,
                  floor: int, keys: list | None = None, pairs: bool = False) -> list[dict]:
    key = _ORIGIN_KEY[level]
    base = (_PAIR_BASE[level].format(sums=_PAIR_SUMS, where=where) if pairs
            else _ORIGIN_BASE[level].format(sums=_ORIGIN_SUMS, where=where))
    sql = f"SELECT * FROM ({base}) WHERE reqs>=?"
    params = args + (floor,)
    if keys is not None:
        sql += f" AND {key} IN ({','.join('?' * len(keys))})"
        params += tuple(keys)
    sql += f" ORDER BY {_ORDER_SQL[sort]} {'DESC' if descending else 'ASC'}, reqs DESC, {key} LIMIT ?"
    rows = _rows(conn, sql, params + (limit,))
    if level == "prefixes" and rows and not pairs:
        # How many addresses each listed prefix had. The stored figure is only filled
        # in when a bucket closes, so count the live rows too and take the larger.
        marks = ",".join("?" * len(rows))
        counted = dict(conn.execute(
            f"SELECT prefix, COUNT(DISTINCT ip) FROM ip_stats WHERE {where} AND prefix IN ({marks}) "
            "GROUP BY prefix", args + tuple(row["prefix"] for row in rows)).fetchall())
        for row in rows:
            row["ips"] = max(row["ips"] or 0, counted.get(row["prefix"], 0))
    return rows


def _origin_total(conn, site: str, since: int) -> tuple[int, int]:
    """All requests and bytes in the period, to work out what share an origin had.

    The origin lists cannot answer this themselves: only the busiest origins of each
    bucket are kept. The 10-minute points count everything, they start on the same
    boundaries as the origin buckets, and they are kept just as long.
    """
    reqs, nbytes = conn.execute(
        "SELECT SUM(json_extract(data, '$.r')), SUM(json_extract(data, '$.b')) FROM points "
        "WHERE tier=? AND site=? AND ts>=?", (st.TIER_TEN, site, since)).fetchone()
    return int(reqs or 0), int(nbytes or 0)


def _focus_total(conn, site: str, range_key: str, now: float, focus: Focus) -> tuple[int, int]:
    """All requests and bytes of the focus in the period, for the shares within it."""
    _since, where, args = _scope(site, range_key, now)
    table = _focus_home(focus)
    cond, more = _focus_cond(focus, table)
    reqs, nbytes = conn.execute(f"SELECT SUM(reqs), SUM(bytes) FROM {table} WHERE {where} AND {cond}",
                                args + more).fetchone()
    return int(reqs or 0), int(nbytes or 0)


def _origin_part(path: str, site: str, range_key: str, now: float, level: str, sort: str, descending: bool,
                 limit: int, floor: int, focus: Focus | None = None) -> tuple[list[dict], int, int]:
    """One machine's list, already in order, and the machine's totals for the period.

    With a focus the totals are those of the focus, so that a row's share says how
    much of it the row accounts for.
    """
    scope = _origin_scope(site, range_key, now, level, focus)
    conn = connect(path)
    if conn is None or scope is None:
        if conn is not None:
            conn.close()
        return [], 0, 0
    since, where, args, pairs = scope
    try:
        rows = _origin_query(conn, where, args, level, sort, descending, limit, floor, pairs=pairs)
        if focus is not None:
            return (rows, *_focus_total(conn, site, range_key, now, focus))
        return (rows, *_origin_total(conn, site, since))
    except sqlite3.OperationalError:
        # A database from before pairs were kept, that has had no packet since.
        return [], 0, 0
    finally:
        conn.close()


def _origin_exact(path: str, site: str, range_key: str, now: float, level: str,
                  keys: list, focus: Focus | None = None) -> tuple[list[dict], dict]:
    """What one machine has on exactly these origins, however small they are there."""
    scope = _origin_scope(site, range_key, now, level, focus)
    conn = connect(path)
    if conn is None or scope is None:
        if conn is not None:
            conn.close()
        return [], {}
    _since, where, args, pairs = scope
    try:
        rows = _origin_query(conn, where, args, level, "reqs", True, len(keys), 1, keys, pairs)
        members: dict = {}
        if level in _MEMBERS_SQL:
            sql = _MEMBERS_SQL[level].format(table="pair_stats" if pairs else _ORIGIN_TABLE[level],
                                             where=where, marks=",".join("?" * len(keys)))
            for owner, member in conn.execute(sql, args + tuple(keys)):
                members.setdefault(owner, set()).add(member)
        return rows, members
    except sqlite3.OperationalError:
        return [], {}
    finally:
        conn.close()


def _add_origins(parts, key: str) -> dict:
    """Adds the same origin's rows from several machines together."""
    merged: dict = {}
    for rows in parts:
        for row in rows:
            have = merged.get(row[key])
            if have is None:
                merged[row[key]] = dict(row)
                continue
            for name in _ORIGIN_FIELDS:
                have[name] += row[name]
            if "uas" in row:
                have["uas"] = (have["uas"] or 0) | (row["uas"] or 0)
            for name in ("ips", "prefixes"):
                # The same addresses turn up on several machines, so adding these
                # counts up would overstate them. The largest is at least true.
                if name in row:
                    have[name] = max(have[name] or 0, row[name] or 0)
    return merged


def origins(paths: list[str], site: str, range_key: str, now: float, level: str, sort: str,
            descending: bool, top_n: int, ipdata, focus: Focus | None = None) -> dict:
    """One origin list, in the order asked for, for one client or several added together.

    With a focus the list is narrowed to it: the prefixes and addresses of one network,
    the addresses of one prefix or block, or the origins that sent one user agent.
    """
    key = _ORIGIN_KEY[level]
    floor = RATIO_FLOOR if sort in RATIO_SORTS else 1
    since, _where, _args = _scope(site, range_key, now)
    total_reqs = total_bytes = 0
    rows: list[dict] = []
    if len(paths) == 1:
        rows, total_reqs, total_bytes = _origin_part(paths[0], site, range_key, now, level, sort, descending,
                                                     top_n, floor, focus)
    elif paths:
        # Across the fleet this takes two rounds. First every machine names its own
        # front-runners in the order asked for, a longer list than is shown so that an
        # origin that is middling everywhere but large in total can still make it.
        # Then every machine is asked what it has on the best of those, including the
        # machines where the origin was too small to be named. Without the second
        # round a ratio such as the error share would be worked out from only the
        # machines where the origin happened to stand out.
        firsts = list(_pool.map(lambda p: _origin_part(p, site, range_key, now, level, sort, descending,
                                                       top_n * 8, floor, focus), paths))
        total_reqs = sum(part[1] for part in firsts)
        total_bytes = sum(part[2] for part in firsts)
        named = _rank(list(_add_origins((part[0] for part in firsts), key).values()), key, sort, descending)
        keys = [row[key] for row in named[:top_n * 4]]
        if keys:
            seconds = list(_pool.map(lambda p: _origin_exact(p, site, range_key, now, level, keys, focus), paths))
            merged = _add_origins((part[0] for part in seconds), key)
            if level in _MEMBER_COUNT:
                members: dict = {}
                for _exact_rows, found in seconds:
                    for owner, group in found.items():
                        members.setdefault(owner, set()).update(group)
                for owner, group in members.items():
                    if owner in merged:
                        merged[owner][_MEMBER_COUNT[level]] = len(group)
            rows = _rank([row for row in merged.values() if row["reqs"] >= floor], key, sort, descending)[:top_n]

    for row in rows:
        row["score"] = round(type_score(row), 3)
        row["avg_ms"] = round(row.pop("dur", 0) / max(1, row["reqs"]) / 1000.0, 2)
        row["as_name"] = ipdata.as_name(row["asn"])
        if "uas" in row:
            row["agents"], row["agents_capped"] = ua.distinct_estimate(row.pop("uas") or 0)
        if level == "ips":
            row["known"] = ipdata.known_host(row["ip"])
    return {
        "level": level, "sort": sort, "order": "desc" if descending else "asc", "since": since,
        "focus": focus.text if focus else "",
        "min_requests": floor if floor > 1 else 0,
        "total": {"reqs": total_reqs, "bytes": total_bytes},
        "rows": rows,
    }


# ----------------------------------------------------------------------------------
# Findings, sites, and odds and ends
# ----------------------------------------------------------------------------------


def findings(path: str, active_only: bool, limit: int = 500) -> list[dict]:
    conn = connect(path)
    if conn is None:
        return []
    try:
        sql = "SELECT id, kind, level, key, severity, first_seen, last_seen, active, details FROM findings "
        if active_only:
            sql += "WHERE active=1 "
        sql += "ORDER BY active DESC, last_seen DESC LIMIT ?"
        rows = []
        for fid, kind, level, key, severity, first, last, active, details in conn.execute(sql, (limit,)):
            rows.append({"id": fid, "kind": kind, "level": level, "key": key, "severity": severity,
                         "first_seen": first, "last_seen": last, "active": bool(active),
                         "details": json.loads(details)})
        return rows
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def finding_counts(path: str) -> dict:
    conn = connect(path)
    if conn is None:
        return {}
    try:
        return dict(conn.execute("SELECT severity, COUNT(*) FROM findings WHERE active=1 GROUP BY severity"))
    except sqlite3.Error:
        return {}
    finally:
        conn.close()


def sites(path: str, range_key: str | None = None, now: float | None = None) -> list[dict]:
    """The sites a machine has served, by name.

    With a range, only those that had a request in that period. That is what the
    dashboard's Site menu asks for: a name nobody has asked for lately would only be
    in the way there, and picking it would show empty charts. A site's last_seen is
    the time of its latest request, so comparing it to the start of the period is
    all it takes.
    """
    conn = connect(path)
    if conn is None:
        return []
    since = 0
    if range_key is not None:
        since = int((time.time() if now is None else now) - RANGES[range_key][0])
    try:
        return [{"site": site, "first_seen": first, "last_seen": last} for site, first, last in
                conn.execute("SELECT site, first_seen, last_seen FROM sites WHERE last_seen>=? ORDER BY site",
                             (since,))]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def file_size(path: str) -> int:
    total = 0
    for suffix in ("", "-wal"):
        try:
            total += os.path.getsize(path + suffix)
        except OSError:
            pass
    return total


# ----------------------------------------------------------------------------------
# Everything about one origin or one user agent
# ----------------------------------------------------------------------------------
#
# What the dashboard shows when it is zoomed in: how much the focus did over time,
# on which sites and machines, which paths it asked for, and which user agents an
# origin sent. (Who sent a
# user agent is an origin list; see origins() above.) It is read from the tallies,
# so it comes in their steps, 10 minutes or a day, and it only knows what the
# tallies kept: something that was never among the busiest of a step has gaps.


def _focus_part(path: str, site: str, range_key: str, now: float, focus: Focus, limit: int) -> dict | None:
    """What one machine has on the focus, as rows that can be added to another machine's."""
    since, where, args = _scope(site, range_key, now)
    conn = connect(path)
    if conn is None:
        return None
    table = _focus_home(focus)
    cond, more = _focus_cond(focus, table)
    mine, margs = f"{where} AND {cond}", args + more
    # ua_stats says what kind of client a row is in a column, as the pairs do.
    sums = _PAIR_SUMS if table == "ua_stats" else _ORIGIN_SUMS
    counts = "SUM(reqs) reqs, SUM(bytes) bytes, SUM(e4) e4, SUM(e5) e5"
    pcond, pmore = _focus_cond(focus, "pair_stats")     # the pairs and the paths share their columns
    try:
        part: dict[str, Any] = {"asn": None, "paths": []}
        part["buckets"] = _rows(conn, f"SELECT bucket, {sums} FROM {table} WHERE {mine} GROUP BY bucket", margs)
        part["sites"] = _rows(conn, f"SELECT site, {sums} FROM {table} WHERE {mine} GROUP BY site "
                                    "ORDER BY reqs DESC LIMIT ?", margs + (limit,))
        if table == "ua_stats":
            # The exact strings behind it, and how each was judged.
            part["agents"] = _rows(conn, f"SELECT ua, MAX(agent) agent, verdict, reason, {counts} FROM ua_stats "
                                         f"WHERE {mine} GROUP BY ua, verdict, reason ORDER BY reqs DESC LIMIT ?",
                                   margs + (limit,))
        else:
            row = conn.execute(f"SELECT asn FROM {table} WHERE {mine} ORDER BY bucket DESC LIMIT 1", margs).fetchone()
            part["asn"] = row[0] if row else None
            part["agents"] = _rows(conn, f"""
                SELECT n.ua ua, n.name agent, g.verdict verdict, g.reason reason,
                       g.reqs reqs, g.bytes bytes, g.e4 e4, g.e5 e5
                FROM (SELECT agent, verdict, reason, {counts} FROM pair_stats WHERE {where} AND {pcond}
                      GROUP BY agent, verdict, reason ORDER BY reqs DESC LIMIT ?) g
                LEFT JOIN agent_names n ON n.agent=g.agent ORDER BY g.reqs DESC""", args + pmore + (limit,))
        part["all"] = _origin_total(conn, site, since)
        try:
            part["paths"] = _rows(conn, f"""
                SELECT n.text uri, g.reqs reqs, g.bytes bytes, g.dur dur, g.errs errs
                FROM (SELECT uri, SUM(reqs) reqs, SUM(bytes) bytes, SUM(dur) dur, SUM(errs) errs
                      FROM path_stats WHERE {where} AND {pcond} GROUP BY uri ORDER BY reqs DESC LIMIT ?) g
                LEFT JOIN uri_names n ON n.uri=g.uri ORDER BY g.reqs DESC""", args + pmore + (limit,))
        except sqlite3.OperationalError:
            pass        # a database that has pairs, but is from before paths were kept
        return part
    except sqlite3.OperationalError:
        # A database from before this was kept, that has had no packet since.
        return None
    finally:
        conn.close()


def _add_fields(total: dict, row: dict) -> None:
    for name in _ORIGIN_FIELDS:
        total[name] = total.get(name, 0) + (row.get(name) or 0)


def _summary(row: dict) -> dict:
    """One row of counters, with the figures worked out that people read."""
    out = {name: row.get(name, 0) for name in _ORIGIN_FIELDS if name != "dur"}
    out["avg_ms"] = round(row.get("dur", 0) / max(1, out["reqs"]) / 1000.0, 2)
    out["score"] = round(type_score(out), 3)
    return out


def focus_activity(clients: list[tuple[str, str, str]], site: str, range_key: str, now: float,
                   focus: Focus, top_n: int, ipdata) -> dict:
    """The activity of one origin or user agent. clients is [(id, name, database path)]."""
    res = RANGES[range_key][2]
    step = st.FINE if res == st.RES_FINE else st.DAY
    since, _where, _args = _scope(site, range_key, now)
    parts = list(_pool.map(lambda c: _focus_part(c[2], site, range_key, now, focus, top_n * 4), clients))

    buckets: dict[int, dict] = {}
    sites: dict[str, dict] = {}
    agents: dict[tuple, dict] = {}
    paths: dict[str, dict] = {}
    machines: list[dict] = []
    total: dict = {}
    all_reqs = all_bytes = 0
    asn = None
    for (client_id, name, _path), part in zip(clients, parts):
        if part is None:
            continue
        all_reqs += part["all"][0]
        all_bytes += part["all"][1]
        if part["asn"] is not None:
            asn = part["asn"]
        here: dict = {}
        for row in part["buckets"]:
            _add_fields(buckets.setdefault(row["bucket"], {}), row)
            _add_fields(here, row)
        if here.get("reqs"):
            _add_fields(total, here)
            machines.append({"client": client_id, "name": name, **_summary(here)})
        for row in part["sites"]:
            _add_fields(sites.setdefault(row["site"], {}), row)
        for row in part["paths"]:
            have = paths.setdefault(row["uri"] or "", {"reqs": 0, "bytes": 0, "dur": 0, "errs": 0})
            for name in have:
                have[name] += row[name] or 0
        for row in part["agents"]:
            have = agents.setdefault((row["ua"], row["verdict"], row["reason"]), dict(row, reqs=0, bytes=0, e4=0, e5=0))
            for name in ("reqs", "bytes", "e4", "e5"):
                have[name] += row[name] or 0

    stamps = list(range(since, int(now) + 1, step))
    series: dict[str, list] = {name: [] for name in ("reqs", "rpm", "bps", "e4pm", "e5pm", "avg_ms")}
    for name in VERDICT_KEYS:
        series["v_" + name] = []
    for stamp in stamps:
        row = buckets.get(stamp, {})
        # The step that is still filling is measured against the time it has had.
        minutes = max(60.0, min(step, now - stamp)) / 60.0
        reqs = row.get("reqs", 0)
        series["reqs"].append(reqs)
        series["rpm"].append(round(reqs / minutes, 3))
        series["bps"].append(round(row.get("bytes", 0) / (minutes * 60.0), 1))
        series["e4pm"].append(round(row.get("e4", 0) / minutes, 3))
        series["e5pm"].append(round(row.get("e5", 0) / minutes, 3))
        series["avg_ms"].append(round(row["dur"] / reqs / 1000.0, 2) if reqs else None)
        for name in VERDICT_KEYS:
            series["v_" + name].append(round(row.get(name, 0) / minutes, 3))

    agent_rows = []
    for row in sorted(agents.values(), key=lambda r: -r["reqs"])[:top_n]:
        reason = row.pop("reason")
        row["verdict"] = VERDICT_KEYS[row["verdict"]]
        row["reason"] = ua.REASONS[reason][1] if 0 <= reason < len(ua.REASONS) else ""
        agent_rows.append(row)

    about: dict[str, Any] = {}
    if focus.kind == "ip":
        asn, prefix = ipdata.lookup(focus.key)
        about.update(prefix=prefix, block=address_block(focus.key), known=ipdata.known_host(focus.key))
    elif focus.kind == "asn":
        asn = focus.key
    elif focus.kind == "ua" and agent_rows:
        about["agent"] = agent_rows[0]["agent"]
    if focus.kind not in AGENT_KINDS and asn is not None:
        about.update(asn=asn, as_name=ipdata.as_name(asn))

    path_rows = [{"uri": uri, "reqs": row["reqs"], "bytes": row["bytes"], "errs": row["errs"],
                  "avg_ms": round(row["dur"] / max(1, row["reqs"]) / 1000.0, 2)} for uri, row in paths.items()]
    path_rows.sort(key=lambda r: (-r["reqs"], r["uri"]))
    machines.sort(key=lambda r: -r["reqs"])
    site_rows = [{"site": name, **_summary(row)} for name, row in sites.items()]
    site_rows.sort(key=lambda r: -r["reqs"])
    return {
        "focus": focus.text, "kind": focus.kind, "key": focus.key, "about": about,
        "range": range_key, "since": since, "from": since, "to": int(now), "step": step,
        "t": stamps, "series": series,
        "totals": _summary(total) if total else None,
        "all": {"reqs": all_reqs, "bytes": all_bytes},
        "sites": site_rows[:top_n], "machines": machines[:top_n * 4], "agents": agent_rows,
        "paths": path_rows[:top_n],
    }
