"""Turning log lines into tallies and packets on the client."""

import time

from churn.client import tally
from tests.conftest import log_line

# The client only passes these strings on; whether the version is a current one is
# the server's business, so a fixed example will do here.
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/135.0.0.0 Safari/537.36")
CHROME_HINTS = '"Chromium";v="135", "Google Chrome";v="135", "Not.A/Brand";v="99"'


def test_line_is_parsed_with_and_without_the_marker():
    now = time.time()
    with_marker = tally.parse_line(log_line(now))
    without = tally.parse_line(log_line(now, marker=False))
    assert with_marker == without
    assert with_marker["client_ip"] == "192.0.2.10"
    assert tally.parse_line(b"this is not json") is None
    assert tally.parse_line(b"<%JSON:apache_access%> {broken") is None


def test_time_formats():
    assert tally.parse_time("2026-12-04T09:52:46+0000") == 1796377966
    assert tally.parse_time("2026-12-04T10:52:46+0100") == 1796377966
    assert tally.parse_time("yesterday") is None


def test_fresh_entries_go_live_and_old_ones_are_filed_by_minute(client_cfg):
    now = time.time()
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", [
        log_line(now - 1),
        log_line(now - 2, status=503),
        log_line(now - 3600, ip="198.51.100.7"),
        log_line(now - 3601, ip="198.51.100.7"),
        b"garbage",
    ])
    assert agg.bad_lines == 1

    live = agg.take_live(int(now) // 5 * 5)
    packet = live.to_packet("web1", client_cfg.limits)
    assert packet["kind"] == "live" and packet["span"] == 5
    site = packet["sites"]["www.example.org"]
    assert site["r"] == 2 and site["b"] == 2000
    assert site["st"] == {"200": 1, "503": 1}

    late = agg.take_late(everything=True)
    assert sum(t.sites["www.example.org"].requests for t in late) == 2
    for t in late:
        assert t.kind == "late" and t.span == 60 and t.start % 60 == 0


def test_backfill_files_everything_by_its_own_time(client_cfg):
    now = time.time()
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", [log_line(now - 1), log_line(now - 2)], force_late=True)
    assert agg.take_live(0).is_empty()
    assert sum(t.sites["www.example.org"].requests for t in agg.take_late(everything=True)) == 2


def test_packet_lists_origins_by_site_address_and_agent(client_cfg):
    now = time.time()
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", [
        log_line(now, ip="192.0.2.10", agent="curl/8.5.0", size=100, duration=1000),
        log_line(now, ip="192.0.2.10", agent="curl/8.5.0", size=200, duration=3000, status=404),
        log_line(now, ip="192.0.2.10", agent=CHROME),
        log_line(now, ip="192.0.2.11", agent="curl/8.5.0", site="other.example.org"),
    ])
    packet = agg.take_live(0).to_packet("web1", client_cfg.limits)
    assert sorted(packet["site_names"]) == ["other.example.org", "www.example.org"]
    assert len(packet["agents"]) == 2
    assert len(packet["origins"]) == 3

    names, agents = packet["site_names"], packet["agents"]
    rows = {(names[s], ip, agents[a][0]): rest for s, ip, a, _flags, *rest in packet["origins"]}
    reqs, size, duration, e4, e5 = rows[("www.example.org", "192.0.2.10", "curl/8.5.0")]
    assert (reqs, size, duration, e4, e5) == (2, 300, 4000, 1, 0)
    # The Host header is reported for the machine as a whole.
    assert packet["hosts"] == {"www.example.org": 3, "other.example.org": 1}


def test_site_is_the_servername_not_the_host_header(client_cfg):
    now = time.time()
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", [log_line(now, site="real.example.org", vhost="whatever-the-visitor-sent.example")])
    packet = agg.take_live(0).to_packet("web1", client_cfg.limits)
    assert packet["site_names"] == ["real.example.org"]
    assert packet["hosts"] == {"whatever-the-visitor-sent.example": 1}


def test_a_line_without_a_servername_does_not_turn_its_host_header_into_a_site(client_cfg, caplog):
    now = time.time()
    agg = tally.Aggregator(client_cfg)
    # Three visitors asking for hosts of their own invention, in a log whose lines
    # carry no virtual host name (missing, empty, or null).
    lines = [log_line(now, vhost="scanner-one.invalid", servername=""),
             log_line(now, vhost="scanner-two.invalid", servername=None),
             log_line(now, vhost="198.51.100.7:8080", servername="")]
    with caplog.at_level("WARNING", logger="churn.client.tally"):
        agg.ingest("/var/log/apache2/other_access.log", lines)
        agg.ingest("/var/log/apache2/other_access.log", lines)
    packet = agg.take_live(0).to_packet("web1", client_cfg.limits)
    assert packet["site_names"] == [tally.NO_SERVERNAME]
    assert packet["sites"][tally.NO_SERVERNAME]["r"] == 6
    # What they asked for is still on record, in the Host header list where it belongs.
    assert set(packet["hosts"]) == {"scanner-one.invalid", "scanner-two.invalid", "198.51.100.7:8080"}
    # The operator is told once per log file, not once per line.
    warnings = [r for r in caplog.records if "servername" in r.getMessage()]
    assert len(warnings) == 1 and "other_access.log" in warnings[0].getMessage()


def test_ignored_uris_are_left_out(client_cfg):
    client_cfg.logs.ignore_uris = ["/server-status"]
    now = time.time()
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", [log_line(now, uri="/server-status?auto"), log_line(now, uri="/")])
    assert agg.ignored == 1
    assert agg.take_live(0).sites["www.example.org"].requests == 1


def test_origin_list_is_capped_but_totals_stay_exact(client_cfg):
    client_cfg.limits.max_origins_per_packet = 10
    now = time.time()
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", [log_line(now, ip=f"203.0.113.{i}") for i in range(50)])
    packet = agg.take_live(0).to_packet("web1", client_cfg.limits)
    assert len(packet["origins"]) == 10
    assert packet["sites"]["www.example.org"]["r"] == 50
    assert packet["stats"]["dropped_origins"] == 40


def test_packet_says_which_address_asked_for_which_path(client_cfg):
    now = time.time()
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", [log_line(now, ip="192.0.2.10", uri="/a", size=100, duration=2000)] * 3
               + [log_line(now, ip="192.0.2.10", uri="/b", status=404)]
               + [log_line(now, ip="192.0.2.10", uri="/a", agent="Wget/1.21")]
               + [log_line(now, ip="198.51.100.5", uri="/a", site="other.example.org", status=503)])
    packet = agg.take_live(0).to_packet("web1", client_cfg.limits)
    names, agents, sites = packet["path_names"], packet["agents"], packet["site_names"]
    assert names == ["/a", "/b"]                     # every path is written out once
    rows = {(sites[si], ip, agents[ai][0], names[ui]): rest for si, ip, ai, ui, *rest in packet["paths"]}
    assert rows == {
        ("www.example.org", "192.0.2.10", "curl/8.5.0", "/a"): [3, 300, 6000, 0],
        ("www.example.org", "192.0.2.10", "curl/8.5.0", "/b"): [1, 1000, 1500, 1],
        ("www.example.org", "192.0.2.10", "Wget/1.21", "/a"): [1, 1000, 1500, 0],
        ("other.example.org", "198.51.100.5", "curl/8.5.0", "/a"): [1, 1000, 1500, 1],
    }
    assert packet["stats"]["dropped_paths"] == 0


def test_path_list_is_capped_and_can_be_switched_off(client_cfg):
    client_cfg.limits.max_paths_per_packet = 10
    now = time.time()
    lines = [log_line(now, uri=f"/page/{i}") for i in range(50)]
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", lines)
    packet = agg.take_live(0).to_packet("web1", client_cfg.limits)
    assert len(packet["paths"]) == len(packet["path_names"]) == 10
    assert packet["stats"]["dropped_paths"] == 40
    assert packet["sites"]["www.example.org"]["r"] == 50      # the totals are not touched by the cap

    client_cfg.limits.max_paths_per_packet = 0
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", lines)
    packet = agg.take_live(0).to_packet("web1", client_cfg.limits)
    assert packet["paths"] == [] and packet["path_names"] == [] and packet["stats"]["dropped_paths"] == 0


def test_hyphenated_client_hint_fields_are_understood(client_cfg):
    now = time.time()
    hints = CHROME_HINTS
    line = log_line(now, agent=CHROME, **{"sec-ch-ua": hints})
    # Drop the underscore spelling so only the hyphenated one is present.
    line = line.replace(b'"sec_ch_ua": "-", ', b"")
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", [line])
    packet = agg.take_live(0).to_packet("web1", client_cfg.limits)
    assert packet["agents"][0][1] == hints
