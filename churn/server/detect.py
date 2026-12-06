"""Spotting origins that stand out.

Once a minute, for each client, the last few minutes of traffic are looked at on
three levels: single addresses, announced network prefixes, and whole autonomous
systems. An origin is flagged when any of these holds:

  high_requests      more requests per minute than the configured limit
  high_traffic       more megabytes per minute than the configured limit
  outsized_share     it accounts for an outsized share of all the machine's requests
  far_above_typical  an address many times busier than a busy, ordinary address
  faked_agent        many requests with a user agent that is contradicted
  mostly_errors      nearly everything it asks for is answered with a 4xx

The first two are absolute and suit busy machines. The next two compare an origin
with its neighbours, which is what catches a quiet site being hammered at a rate
that would be unremarkable elsewhere.

"A busy, ordinary address" is the one at a high percentile of all addresses, the
95th unless configured otherwise: the address that sent more than 19 out of 20
others. The median is no use for this. Most addresses visit a web server once in
ten minutes, so the median is 1 and "many times the median" is simply a fixed
number of requests. The mean is no better: it is pulled up by the very addresses
the rule is meant to catch.

One finding is kept per origin, listing every rule it tripped. It stays active for
as long as the origin keeps tripping a rule and is closed after a quiet spell.
"""

from __future__ import annotations

import json
import logging

from . import asn as asnmod
from . import sketch as sk
from . import store as st

log = logging.getLogger("churn.server.detect")

RULES = {
    "high_requests": "Very high request rate",
    "high_traffic": "Very high traffic volume",
    "outsized_share": "Outsized share of all requests",
    "far_above_typical": "Far busier than the typical visitor",
    "faked_agent": "Faked user agents",
    "mostly_errors": "Mostly error responses",
}
LEVELS = ("ip", "prefix", "asn")
SEVERITIES = ("notice", "warning", "critical")


def _typical(conn, since: int, percentile: float) -> float:
    """How many requests the address at this percentile sent: busier than that share of all addresses.

    The address list cannot be taken at face value here. A 10-minute bucket that has
    closed holds only its busiest addresses, so right after a bucket closes the list
    is all heavy hitters and its 95th percentile is far too high. The points do
    count every address (as a sketch), so the number of addresses comes from there.
    The addresses missing from the list are the quiet ones, which means the busy end
    is complete, and the address looked for is found by counting down from the top.

    Should it be among those that were dropped, the least busy address still listed
    is used. That is too high rather than too low, which errs on the side of fewer
    findings.
    """
    listed = conn.execute("SELECT COUNT(DISTINCT ip) FROM ip_stats WHERE res=? AND bucket>=?",
                          (st.RES_FINE, since)).fetchone()[0]
    if not listed:
        return 0.0
    seen = sk.Sketch()
    for (data,) in conn.execute("SELECT data FROM points WHERE tier=? AND site='' AND ts>=?", (st.TIER_TEN, since)):
        try:
            seen.merge(sk.Sketch.load(json.loads(data).get("u")))
        except (ValueError, TypeError, AttributeError):
            continue
    everyone = max(listed, seen.count())
    busier = int(everyone * (100.0 - min(100.0, max(0.0, percentile))) / 100.0)
    row = conn.execute(
        "SELECT SUM(reqs) r FROM ip_stats WHERE res=? AND bucket>=? GROUP BY ip ORDER BY r DESC LIMIT 1 OFFSET ?",
        (st.RES_FINE, since, min(busier, listed - 1))).fetchone()
    return float(row[0]) if row else 0.0


def _rules_for(level: str, row: dict, cfg, total_requests: int, minutes: float, typical: float) -> list[dict]:
    """Every rule this origin trips, each with a sentence saying why."""
    hits = []
    requests, nbytes = row["reqs"], row["bytes"]
    rpm = requests / minutes
    mbpm = nbytes / 1048576 / minutes

    limit = float(cfg.requests_per_minute[level])
    if limit > 0 and rpm >= limit:
        hits.append({"rule": "high_requests", "factor": rpm / limit,
                     "text": f"{rpm:,.0f} requests per minute (limit {limit:,.0f})"})
    limit = float(cfg.mbytes_per_minute[level])
    if limit > 0 and mbpm >= limit:
        hits.append({"rule": "high_traffic", "factor": mbpm / limit,
                     "text": f"{mbpm:,.0f} MiB per minute (limit {limit:,.0f})"})
    share_limit = float(cfg.share_of_requests[level])
    if (share_limit > 0 and total_requests >= int(cfg.share_min_total)
            and requests >= int(cfg.share_min_requests) and requests / total_requests >= share_limit):
        share = requests / total_requests
        hits.append({"rule": "outsized_share", "factor": share / share_limit,
                     "text": f"{share:.0%} of all requests to this machine (limit {share_limit:.0%})"})
    # Compared with a busy, ordinary address. On a machine where even that address
    # sent only a handful of requests there is nothing to compare with, and the rule
    # keeps quiet rather than call everything "hundreds of times as busy".
    multiple = float(cfg.typical_multiple)
    if (level == "ip" and multiple > 0 and typical >= max(1.0, float(cfg.typical_floor))
            and requests >= int(cfg.typical_min_requests) and requests >= multiple * typical):
        hits.append({"rule": "far_above_typical", "factor": requests / (multiple * typical),
                     "text": f"{requests / typical:,.0f} times as busy as a busy address here: "
                             f"{float(cfg.typical_percentile):g}% of addresses sent {typical:,.0f} requests or fewer"})
    if level != "asn" and row["fake"] >= int(cfg.faked_min_requests):
        hits.append({"rule": "faked_agent", "factor": 1.0,
                     "text": f"{row['fake']:,} requests with a faked user agent"})
    if (level != "asn" and requests >= int(cfg.error_min_requests)
            and row["e4"] / requests >= float(cfg.error_ratio)):
        hits.append({"rule": "mostly_errors", "factor": 1.0,
                     "text": f"{row['e4'] / requests:.0%} of its requests were answered with a 4xx"})
    return hits


def _severity(hits: list[dict]) -> str:
    worst = "notice"
    for hit in hits:
        if hit["rule"] in ("high_requests", "high_traffic", "outsized_share", "far_above_typical"):
            level = "critical" if hit["factor"] >= 3 else "warning"
            if SEVERITIES.index(level) > SEVERITIES.index(worst):
                worst = level
    return worst


def evaluate(store: st.ClientStore, cfg, ipdata: asnmod.IPData, now: float) -> list[dict]:
    """Looks at one client's recent traffic. Returns the findings that are new."""
    rules = cfg.detection
    window = max(1, int(rules.window_minutes)) * 60
    since = int(now - window) // st.FINE * st.FINE
    minutes = max(1.0, (now - since) / 60.0)
    conn = store.conn
    exempt_asns = {int(a) for a in (rules.exempt_asns or [])}
    exempt_known = bool(rules.exempt_known_hosts)

    total_requests = conn.execute(
        "SELECT COALESCE(SUM(reqs), 0) FROM net_stats WHERE res=? AND bucket>=?", (st.RES_FINE, since)).fetchone()[0]
    if not total_requests:
        _resolve(conn, rules, now)
        return []
    # What a busy, ordinary address sent, for the "far above typical" rule.
    typical = _typical(conn, since, float(rules.typical_percentile))

    # Nothing with fewer requests than this can trip any rule, so don't fetch it.
    floor = max(1, min(int(rules.share_min_requests), int(rules.typical_min_requests),
                       int(rules.faked_min_requests), int(rules.error_min_requests)))
    columns = "SUM(reqs) r, SUM(bytes), SUM(e4), SUM(e5), SUM(fake), SUM(bot)"
    candidates: list[tuple[str, str, dict]] = []
    for ip, asn, prefix, reqs, nbytes, e4, e5, fake, bot in conn.execute(
            f"SELECT ip, MAX(asn), MAX(prefix), {columns} FROM ip_stats WHERE res=? AND bucket>=? "
            "GROUP BY ip HAVING r>=? ORDER BY r DESC LIMIT 500", (st.RES_FINE, since, floor)):
        candidates.append(("ip", ip, {"asn": asn, "prefix": prefix, "reqs": reqs, "bytes": nbytes,
                                      "e4": e4, "e5": e5, "fake": fake, "bot": bot}))
    for prefix, asn, reqs, nbytes, e4, e5, fake, bot, ips in conn.execute(
            f"SELECT prefix, MAX(asn), {columns}, MAX(ips) FROM net_stats WHERE res=? AND bucket>=? "
            "GROUP BY prefix HAVING r>=? ORDER BY r DESC LIMIT 300", (st.RES_FINE, since, floor)):
        candidates.append(("prefix", prefix, {"asn": asn, "prefix": prefix, "reqs": reqs, "bytes": nbytes,
                                              "e4": e4, "e5": e5, "fake": fake, "bot": bot, "ips": ips}))
    for asn, reqs, nbytes, e4, e5, fake, bot, prefixes in conn.execute(
            f"SELECT asn, {columns}, COUNT(DISTINCT prefix) FROM net_stats WHERE res=? AND bucket>=? "
            "GROUP BY asn HAVING r>=? ORDER BY r DESC LIMIT 200", (st.RES_FINE, since, floor)):
        candidates.append(("asn", f"AS{asn}", {"asn": asn, "prefix": "", "reqs": reqs, "bytes": nbytes,
                                               "e4": e4, "e5": e5, "fake": fake, "bot": bot,
                                               "prefixes": prefixes}))

    # A flagged address also makes its prefix and its AS look busy. Unless the wider
    # group adds something of its own, reporting it again would only be noise.
    covered_prefix: dict[str, int] = {}
    covered_asn: dict[int, int] = {}
    flagged: list[tuple[str, str, str, str, dict]] = []
    for level, key, row in candidates:
        asn = int(row["asn"])
        if asn == asnmod.AS_PRIVATE or asn in exempt_asns:
            continue
        if level == "asn" and asn == asnmod.AS_UNKNOWN:
            continue            # "unrouted" is a bucket of unrelated leftovers, not an operator
        known = ipdata.known_host(key) if level == "ip" else ""
        if known and exempt_known:
            continue
        hits = _rules_for(level, row, rules, total_requests, minutes, typical)
        if not hits:
            continue
        if level == "prefix" and row["reqs"] <= 1.25 * covered_prefix.get(key, 0):
            continue
        if level == "asn" and row["reqs"] <= 1.25 * covered_asn.get(asn, 0):
            continue
        if level == "ip":
            covered_prefix[row["prefix"]] = max(covered_prefix.get(row["prefix"], 0), row["reqs"])
        if level in ("ip", "prefix"):
            covered_asn[asn] = max(covered_asn.get(asn, 0), row["reqs"])
        details = {
            "asn": asn,
            "as_name": ipdata.as_name(asn),
            "prefix": row["prefix"],
            "requests": row["reqs"],
            "bytes": row["bytes"],
            "per_minute": round(row["reqs"] / minutes, 1),
            "share": round(row["reqs"] / total_requests, 4),
            "errors_4xx": row["e4"],
            "errors_5xx": row["e5"],
            "faked": row["fake"],
            "window_minutes": round(minutes, 1),
            "rules": [{"rule": hit["rule"], "text": hit["text"]} for hit in hits],
        }
        if known:
            details["known_host"] = known
        for extra in ("ips", "prefixes"):
            if extra in row:
                details[extra] = row[extra]
        flagged.append((level, key, hits[0]["rule"], _severity(hits), details))

    new: list[dict] = []
    stamp = int(now)
    conn.execute("BEGIN")
    try:
        for level, key, kind, severity, details in flagged:
            existing = conn.execute(
                "SELECT id, severity, details FROM findings WHERE active=1 AND level=? AND key=?",
                (level, key)).fetchone()
            if existing:
                # Remember the worst it has been, not just how it looks right now.
                old = json.loads(existing[2])
                details["peak_per_minute"] = max(details["per_minute"], old.get("peak_per_minute", 0))
                worst = max(severity, existing[1], key=SEVERITIES.index)
                conn.execute("UPDATE findings SET last_seen=?, kind=?, severity=?, details=? WHERE id=?",
                             (stamp, kind, worst, json.dumps(details), existing[0]))
            else:
                details["peak_per_minute"] = details["per_minute"]
                cursor = conn.execute(
                    "INSERT INTO findings (kind, level, key, severity, first_seen, last_seen, active, details) "
                    "VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                    (kind, level, key, severity, stamp, stamp, json.dumps(details)))
                new.append({"id": cursor.lastrowid, "kind": kind, "level": level, "key": key,
                            "severity": severity, "first_seen": stamp, "details": details})
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    _resolve(conn, rules, now)
    return new


def _resolve(conn, rules, now: float) -> None:
    conn.execute("UPDATE findings SET active=0 WHERE active=1 AND last_seen<?",
                 (int(now - float(rules.resolve_after_minutes) * 60),))


def describe(finding: dict, client_name: str) -> str:
    """One line of plain text for a finding, as used in webhook messages."""
    details = finding["details"]
    what = {"ip": "Address", "prefix": "Network", "asn": "AS"}[finding["level"]]
    owner = details.get("as_name", "")
    reasons = "; ".join(rule["text"] for rule in details.get("rules", []))
    key = finding["key"]
    if finding["level"] != "asn" and details.get("asn", 0) > 0:
        key = f"{key} (AS{details['asn']})"
    return f"[{finding['severity']}] {client_name}: {what} {key}, {owner}: {reasons}"
