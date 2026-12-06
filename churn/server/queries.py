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
import json
import os
import sqlite3
import threading
import time
from typing import Any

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
_SCORE_SQL = "(" + " + ".join(f"{name}*{weight}" for name, weight in TYPE_WEIGHTS.items() if weight) + ")/MAX(1, reqs)"
_ORDER_SQL = {"reqs": "reqs", "bytes": "bytes", "errors": "(e4 + e5)*1.0/MAX(1, reqs)", "types": _SCORE_SQL}
# What a list is counted in, for the lists where the fleet view has to count members
# across machines: the prefixes of a network, the addresses of a block.
_MEMBERS_SQL = {
    "asns": "SELECT DISTINCT asn, prefix FROM net_stats WHERE {where} AND asn IN ({marks})",
    "blocks": "SELECT DISTINCT addr_block(ip), ip FROM ip_stats WHERE {where} AND addr_block(ip) IN ({marks})",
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


def _origin_query(conn, where: str, args: tuple, level: str, sort: str, descending: bool, limit: int,
                  floor: int, keys: list | None = None) -> list[dict]:
    key = _ORIGIN_KEY[level]
    sql = f"SELECT * FROM ({_ORIGIN_BASE[level].format(sums=_ORIGIN_SUMS, where=where)}) WHERE reqs>=?"
    params = args + (floor,)
    if keys is not None:
        sql += f" AND {key} IN ({','.join('?' * len(keys))})"
        params += tuple(keys)
    sql += f" ORDER BY {_ORDER_SQL[sort]} {'DESC' if descending else 'ASC'}, reqs DESC, {key} LIMIT ?"
    rows = _rows(conn, sql, params + (limit,))
    if level == "prefixes" and rows:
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


def _origin_part(path: str, site: str, range_key: str, now: float, level: str, sort: str, descending: bool,
                 limit: int, floor: int) -> tuple[list[dict], int, int]:
    """One machine's list, already in order, and the machine's totals for the period."""
    since, where, args = _scope(site, range_key, now)
    conn = connect(path)
    if conn is None:
        return [], 0, 0
    try:
        rows = _origin_query(conn, where, args, level, sort, descending, limit, floor)
        return (rows, *_origin_total(conn, site, since))
    finally:
        conn.close()


def _origin_exact(path: str, site: str, range_key: str, now: float, level: str,
                  keys: list) -> tuple[list[dict], dict]:
    """What one machine has on exactly these origins, however small they are there."""
    _since, where, args = _scope(site, range_key, now)
    conn = connect(path)
    if conn is None:
        return [], {}
    try:
        rows = _origin_query(conn, where, args, level, "reqs", True, len(keys), 1, keys)
        members: dict = {}
        if level in _MEMBERS_SQL:
            sql = _MEMBERS_SQL[level].format(where=where, marks=",".join("?" * len(keys)))
            for owner, member in conn.execute(sql, args + tuple(keys)):
                members.setdefault(owner, set()).add(member)
        return rows, members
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
            descending: bool, top_n: int, ipdata) -> dict:
    """One origin list, in the order asked for, for one client or several added together."""
    key = _ORIGIN_KEY[level]
    floor = RATIO_FLOOR if sort in RATIO_SORTS else 1
    since, _where, _args = _scope(site, range_key, now)
    total_reqs = total_bytes = 0
    rows: list[dict] = []
    if len(paths) == 1:
        rows, total_reqs, total_bytes = _origin_part(paths[0], site, range_key, now, level, sort, descending,
                                                     top_n, floor)
    elif paths:
        # Across the fleet this takes two rounds. First every machine names its own
        # front-runners in the order asked for, a longer list than is shown so that an
        # origin that is middling everywhere but large in total can still make it.
        # Then every machine is asked what it has on the best of those, including the
        # machines where the origin was too small to be named. Without the second
        # round a ratio such as the error share would be worked out from only the
        # machines where the origin happened to stand out.
        firsts = list(_pool.map(lambda p: _origin_part(p, site, range_key, now, level, sort, descending,
                                                       top_n * 8, floor), paths))
        total_reqs = sum(part[1] for part in firsts)
        total_bytes = sum(part[2] for part in firsts)
        named = _rank(list(_add_origins((part[0] for part in firsts), key).values()), key, sort, descending)
        keys = [row[key] for row in named[:top_n * 4]]
        if keys:
            seconds = list(_pool.map(lambda p: _origin_exact(p, site, range_key, now, level, keys), paths))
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
