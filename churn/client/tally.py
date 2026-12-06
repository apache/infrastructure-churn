"""Turns log lines into the counts that go into a packet.

Nothing here looks anything up or passes judgement: the client only counts. Which
network an address belongs to and whether a user agent is honest are the server's
business, so those rules can change without touching a single client.

A `Tally` covers one slice of time. Fresh entries go into the tally for the current
interval. Entries that are older than a couple of minutes when we read them (the
backfill after approval, or catching up after the client was stopped) go into one
tally per minute of their own timestamps instead, so history lands where it belongs.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import threading
import time
from typing import Any

from .. import __version__, wire

log = logging.getLogger("churn.client.tally")

# The site that requests are filed under when their log line names no virtual host.
NO_SERVERNAME = "(no servername)"

FRESH_SECONDS = 120          # older entries than this are filed by their own timestamp
LATE_SPAN = 60               # ...in tallies this many seconds wide
MAX_LATE_TALLIES = 30        # flush the oldest when more minutes than this are open

F_HTTPS = 1                  # origin flag: request arrived over HTTPS
F_PREFLIGHT = 2              # origin flag: CORS preflight (OPTIONS)

_time_cache: dict[str, float] = {}


def parse_time(value: str) -> float | None:
    """Epoch seconds for "2026-12-04T09:52:46+0000". Cached, since log lines repeat it."""
    hit = _time_cache.get(value)
    if hit is not None:
        return hit
    try:
        stamp = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except (ValueError, TypeError):
        try:
            stamp = dt.datetime.fromisoformat(value).timestamp()
        except (ValueError, TypeError):
            return None
    if len(_time_cache) > 4096:
        _time_cache.clear()
    _time_cache[value] = stamp
    return stamp


def _int(value) -> int:
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (ValueError, TypeError):
        return 0


def parse_line(line: bytes) -> dict | None:
    """One log line to a dict, or None if it is not an access log entry.

    Lines may carry a `<%JSON:apache_access%>` marker in front of the JSON, so parsing
    starts at the first brace rather than at the first byte.
    """
    start = line.find(b"{")
    if start < 0:
        return None
    try:
        entry = json.loads(line[start:])
    except ValueError:
        return None
    return entry if isinstance(entry, dict) else None


class SiteTally:
    """Request counters for one virtual host."""

    __slots__ = ("requests", "bytes", "dur_sum", "dur_max", "hist", "status", "methods", "protocols", "seconds")

    def __init__(self):
        self.requests = 0
        self.bytes = 0
        self.dur_sum = 0
        self.dur_max = 0
        self.hist = [0] * wire.HIST_BUCKETS
        self.status: dict[int, int] = {}
        self.methods: dict[str, int] = {}
        self.protocols: dict[str, int] = {}
        self.seconds: dict[int, int] = {}     # requests per wall-clock second, for the peak

    def as_dict(self) -> dict:
        hist = list(self.hist)
        while hist and hist[-1] == 0:
            hist.pop()
        return {
            "r": self.requests,
            "b": self.bytes,
            "ds": self.dur_sum,
            "dm": self.dur_max,
            "dh": hist,
            "st": {str(k): v for k, v in self.status.items()},
            "m": self.methods,
            "pr": self.protocols,
            "pk": max(self.seconds.values(), default=0),
        }


class Tally:
    """Everything counted for one slice of time."""

    def __init__(self, start: int, span: int, kind: str):
        self.start = start
        self.span = span
        self.kind = kind                      # "live" or "late"
        self.sites: dict[str, SiteTally] = {}
        self.agents: dict[tuple, int] = {}    # (ua, hints, platform, mobile) -> index
        self.origins: dict[tuple, list] = {}  # (site, ip, agent index, flags) -> counters
        self.uris: dict[tuple, list] = {}     # (site, uri) -> [requests, bytes, dur, errors]
        self.paths: dict[tuple, list] = {}    # (site, ip, agent index, uri) -> the same four
        self.path_names: dict[str, int] = {}  # uri -> index, so a path is only sent once
        self.hosts: dict[str, int] = {}
        self.countries: dict[tuple, int] = {}
        self.lines = 0
        self.dropped_origins = 0
        self.dropped_paths = 0

    def add(self, entry: dict, stamp: float, max_origins: int, max_paths: int = 0) -> None:
        # The site is the virtual host's own name and nothing else. The Host header
        # ("vhost") is whatever the visitor chose to send, so it must never stand in
        # for it: every scanner that asks for a made-up host would become a site.
        site_name = str(entry.get("servername") or NO_SERVERNAME).lower()[:120]
        site = self.sites.get(site_name)
        if site is None:
            site = self.sites[site_name] = SiteTally()
        status = _int(entry.get("status"))
        nbytes = _int(entry.get("bytes"))
        duration = max(0, _int(entry.get("duration")))
        method = str(entry.get("request_method") or "-")[:16]
        self.lines += 1

        site.requests += 1
        site.bytes += nbytes
        site.dur_sum += duration
        if duration > site.dur_max:
            site.dur_max = duration
        site.hist[wire.hist_index(duration)] += 1
        site.status[status] = site.status.get(status, 0) + 1
        site.methods[method] = site.methods.get(method, 0) + 1
        protocol = str(entry.get("protocol") or "-")[:16]
        site.protocols[protocol] = site.protocols.get(protocol, 0) + 1
        second = int(stamp)
        site.seconds[second] = site.seconds.get(second, 0) + 1

        is_4xx = 400 <= status < 500
        is_5xx = status >= 500

        # Who asked, and what they said they were.
        ip = str(entry.get("client_ip") or "")
        if ip.startswith("::ffff:") and "." in ip:
            ip = ip[7:]
        hints = entry.get("sec_ch_ua", entry.get("sec-ch-ua"))
        agent_key = (
            str(entry.get("useragent") or "")[:400],
            None if hints is None else str(hints)[:300],
            entry.get("sec_ch_ua_platform", entry.get("sec-ch-ua-platform")),
            entry.get("sec_ch_ua_mobile", entry.get("sec-ch-ua-mobile")),
        )
        agent = self.agents.get(agent_key)
        if agent is None:
            agent = self.agents[agent_key] = len(self.agents)
        flags = 0
        https = entry.get("https_protocol")
        if _int(entry.get("port")) == 443 or (https and https != "-"):
            flags |= F_HTTPS
        if method == "OPTIONS":
            flags |= F_PREFLIGHT
        key = (site_name, ip, agent, flags)
        row = self.origins.get(key)
        if row is None:
            if len(self.origins) >= max_origins:
                self.dropped_origins += 1
                row = None
            else:
                row = self.origins[key] = [0, 0, 0, 0, 0]
        if row is not None:
            row[0] += 1
            row[1] += nbytes
            row[2] += duration
            row[3] += is_4xx
            row[4] += is_5xx

        uri = str(entry.get("uri") or entry.get("request") or "")[:200]
        ukey = (site_name, uri)
        urow = self.uris.get(ukey)
        if urow is None:
            # URIs are unbounded (think of a crawler walking a search page), so the table
            # is capped while it is being built and trimmed again when it is sent.
            if len(self.uris) < 20000:
                urow = self.uris[ukey] = [0, 0, 0, 0]
        if urow is not None:
            urow[0] += 1
            urow[1] += nbytes
            urow[2] += duration
            urow[3] += is_4xx or is_5xx

        # Who asked for what. This is what lets the dashboard show the paths of one
        # address or one user agent. It is the largest list in a packet, so it has a
        # limit of its own; what does not fit is still in every other count.
        if max_paths > 0 and ip:
            pkey = (site_name, ip, agent, uri)
            prow = self.paths.get(pkey)
            if prow is None:
                if len(self.paths) >= max_paths:
                    self.dropped_paths += 1
                else:
                    self.path_names.setdefault(uri, len(self.path_names))
                    prow = self.paths[pkey] = [0, 0, 0, 0]
            if prow is not None:
                prow[0] += 1
                prow[1] += nbytes
                prow[2] += duration
                prow[3] += is_4xx or is_5xx

        host = str(entry.get("vhost") or "")[:120].lower()
        if host and (host in self.hosts or len(self.hosts) < 5000):
            self.hosts[host] = self.hosts.get(host, 0) + 1
        country = entry.get("geo_country")
        if country and country != "-":
            ckey = (site_name, str(country)[:2].upper())
            self.countries[ckey] = self.countries.get(ckey, 0) + 1

    def is_empty(self) -> bool:
        return self.lines == 0

    def peak(self) -> int:
        """The busiest single second across every site."""
        merged: dict[int, int] = {}
        for site in self.sites.values():
            for second, count in site.seconds.items():
                merged[second] = merged.get(second, 0) + count
        return max(merged.values(), default=0)

    def to_packet(self, name: str, limits, system: dict | None = None, extra: dict | None = None) -> dict:
        site_names = list(self.sites)
        index = {site: i for i, site in enumerate(site_names)}
        agents: list[list | None] = [None] * len(self.agents)
        for key, i in self.agents.items():
            agents[i] = list(key)
        uris = sorted(self.uris.items(), key=lambda item: item[1][0], reverse=True)
        hosts = sorted(self.hosts.items(), key=lambda item: item[1], reverse=True)
        packet: dict[str, Any] = {
            "v": wire.PROTOCOL,
            "kind": self.kind,
            "start": self.start,
            "span": self.span,
            "name": name,
            "version": __version__,
            "site_names": site_names,
            "sites": {site: tally.as_dict() for site, tally in self.sites.items()},
            "pk": self.peak(),
            "agents": agents,
            "origins": [[index[s], ip, a, f, *row] for (s, ip, a, f), row in self.origins.items()],
            "uris": [[index[s], u, *row] for (s, u), row in uris[: int(limits.max_uris_per_packet)]],
            "path_names": list(self.path_names),
            "paths": [[index[s], ip, a, self.path_names[u], *row] for (s, ip, a, u), row in self.paths.items()],
            "hosts": dict(hosts[: int(limits.max_hosts_per_packet)]),
            "cc": [[index[s], c, n] for (s, c), n in self.countries.items()],
            "stats": {"lines": self.lines, "dropped_origins": self.dropped_origins,
                      "dropped_paths": self.dropped_paths},
        }
        if system is not None:
            packet["system"] = system
        if extra:
            packet["stats"].update(extra)
        return packet


class Aggregator:
    """Receives raw lines from the tailer and files them into tallies.

    The tailer thread calls ingest(); the packer thread calls take_live() every
    interval and take_late() to collect finished minutes, hence the lock.
    """

    def __init__(self, cfg):
        self.interval = int(cfg.interval)
        self.max_origins = int(cfg.limits.max_origins_per_packet)
        self.max_paths = int(cfg.limits.max_paths_per_packet)
        self.ignore = [str(s).lower() for s in (cfg.logs.ignore_uris or []) if s]
        self.lock = threading.Lock()
        self.live = Tally(0, self.interval, "live")
        self.late: dict[int, Tally] = {}
        self.bad_lines = 0
        self.ignored = 0
        self.total_lines = 0
        self._unnamed_logs: set[str] = set()      # log files already warned about

    def ingest(self, path: str, lines: list[bytes], force_late: bool = False) -> None:
        now = time.time()
        # force_late is the backfill: file everything by its own timestamp.
        fresh_after = float("inf") if force_late else now - FRESH_SECONDS
        with self.lock:
            for line in lines:
                if not line:
                    continue
                entry = parse_line(line)
                if entry is None:
                    self.bad_lines += 1
                    continue
                stamp = parse_time(entry.get("time", ""))
                if stamp is None:
                    self.bad_lines += 1
                    continue
                if self.ignore:
                    uri = str(entry.get("uri") or "").lower()
                    if any(skip in uri for skip in self.ignore):
                        self.ignored += 1
                        continue
                self.total_lines += 1
                if not entry.get("servername") and path not in self._unnamed_logs:
                    self._unnamed_logs.add(path)
                    log.warning('%s has lines without a "servername" field. Their requests are filed under the '
                                'site "%s"; add %%v to the log format to file them under their virtual host.',
                                path, NO_SERVERNAME)
                if stamp >= fresh_after:
                    self.live.add(entry, stamp, self.max_origins, self.max_paths)
                else:
                    minute = int(stamp) // LATE_SPAN * LATE_SPAN
                    tally = self.late.get(minute)
                    if tally is None:
                        tally = self.late[minute] = Tally(minute, LATE_SPAN, "late")
                    tally.add(entry, stamp, self.max_origins, self.max_paths)

    def take_live(self, start: int) -> Tally:
        """Hands over the current interval's tally and starts a new one."""
        with self.lock:
            tally, self.live = self.live, Tally(0, self.interval, "live")
        tally.start = start
        return tally

    def take_late(self, everything: bool = False) -> list[Tally]:
        """Finished minutes of older entries, oldest first.

        The server adds packets for the same minute together, so it does no harm to
        hand a minute over before every file has contributed to it. That is why this
        can simply release the oldest minutes whenever too many are open.
        """
        with self.lock:
            if everything:
                keys = sorted(self.late)
            elif len(self.late) > MAX_LATE_TALLIES:
                keys = sorted(self.late)[: len(self.late) - MAX_LATE_TALLIES]
            else:
                keys = []
            return [self.late.pop(key) for key in keys]

    def has_late(self) -> bool:
        with self.lock:
            return bool(self.late)
