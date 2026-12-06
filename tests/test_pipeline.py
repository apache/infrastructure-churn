"""The whole path a request takes: log line, client tally, signed packet, server
storage, and back out through the queries the dashboard uses.

The client and server halves are joined in-process here, without HTTP in between, so
these tests also guard the packet format the two sides have to agree on.
"""

import time

import pytest

from churn import wire
from churn.client import tally
from churn.server import detect, ingest, queries, registry, store, useragents
from tests.browsers import CHROME, CHROME_HINTS
from tests.conftest import log_line


def packets_from(client_cfg, lines, start=None, force_late=False):
    """What the client would send for these log lines."""
    agg = tally.Aggregator(client_cfg)
    agg.ingest("x.log", lines, force_late=force_late)
    out = []
    live = agg.take_live(start if start is not None else int(time.time()) // 5 * 5)
    if not live.is_empty():
        out.append(live.to_packet("web1", client_cfg.limits))
    out.extend(t.to_packet("web1", client_cfg.limits) for t in agg.take_late(everything=True))
    return out


@pytest.fixture
def db(tmp_path, server_cfg, ipdata):
    path = str(tmp_path / "client.sqlite")
    s = store.ClientStore(path, server_cfg, ipdata, useragents.UAClassifier())
    yield s, path
    s.close()


def store_lines(s, client_cfg, lines, now):
    """Sends these log lines through the client's tally and into a server store."""
    for seq, packet in enumerate(packets_from(client_cfg, lines), 1):
        s.ingest(wire.unpack(wire.pack(packet), 1 << 24), seq, now)
    s.flush()


def origin_list(paths, ipdata, now, level="ips", sort="reqs", descending=True, site="", top_n=25):
    """One of the dashboard's origin lists for the last hour, as it would be sent."""
    paths = paths if isinstance(paths, list) else [paths]
    return queries.origins(paths, site, "1h", now, level, sort, descending, top_n, ipdata)


def test_requests_arrive_in_the_charts_and_the_top_lists(client_cfg, server_cfg, ipdata, db):
    s, path = db
    now = time.time()
    lines = (
        [log_line(now - 1, ip="192.0.2.10", agent="curl/8.5.0", size=500, duration=2000) for _ in range(30)]
        + [log_line(now - 1, ip="192.0.2.11", agent=CHROME, sec_ch_ua=CHROME_HINTS,
                    sec_ch_ua_platform='"Windows"', sec_ch_ua_mobile="?0", size=1000) for _ in range(10)]
        + [log_line(now - 1, ip="198.51.100.5", status=500, site="other.example.org", uri="/broken")
           for _ in range(5)]
    )
    for seq, packet in enumerate(packets_from(client_cfg, lines), 1):
        summary = s.ingest(wire.unpack(wire.pack(packet), 1 << 24), seq, now)
        assert summary["r"] == 45
    s.flush()

    whole = queries.series(path, "", "15m", now)
    assert whole["totals"]["requests"] == 45
    assert whole["totals"]["bytes"] == 30 * 500 + 10 * 1000 + 5 * 1000
    assert whole["totals"]["errors_5xx"] == 5
    assert whole["totals"]["unique"] == 3
    assert whole["totals"]["status"] == {"200": 40, "500": 5}

    # Each site has its own series, keyed by the virtual host's name.
    one = queries.series(path, "other.example.org", "15m", now)
    assert one["totals"]["requests"] == 5
    assert sorted(row["site"] for row in queries.sites(path)) == ["other.example.org", "www.example.org"]

    addresses = origin_list(path, ipdata, now)
    top = addresses["rows"][0]
    assert (top["ip"], top["reqs"], top["asn"], top["prefix"]) == ("192.0.2.10", 30, 64500, "192.0.2.0/24")
    assert top["as_name"] == "EXAMPLE-ONE" and top["tool"] == 30
    # The share an origin had is worked out against everything the machine served.
    assert addresses["total"] == {"reqs": 45, "bytes": 30 * 500 + 10 * 1000 + 5 * 1000}
    prefixes = origin_list(path, ipdata, now, "prefixes")["rows"]
    assert {row["prefix"]: row["reqs"] for row in prefixes} == {"192.0.2.0/24": 40, "198.51.100.0/24": 5}
    assert {row["prefix"]: row["ips"] for row in prefixes} == {"192.0.2.0/24": 2, "198.51.100.0/24": 1}
    networks = origin_list(path, ipdata, now, "asns")["rows"]
    assert {row["asn"]: row["reqs"] for row in networks} == {64500: 40, 64501: 5}

    tables = queries.tables([path], "", "1h", now, 25)
    assert tables["verdicts"]["tool"]["reqs"] == 35 and tables["verdicts"]["browser"]["reqs"] == 10
    assert tables["uris"][0]["uri"] == "/index.html"

    only_other = origin_list(path, ipdata, now, site="other.example.org")
    assert [row["ip"] for row in only_other["rows"]] == ["198.51.100.5"]
    assert only_other["total"]["reqs"] == 5


def test_packets_for_the_same_period_add_up(client_cfg, db):
    s, path = db
    now = time.time()
    start = int(now) // 60 * 60 - 60
    for seq in (1, 2, 3):
        (packet,) = packets_from(client_cfg, [log_line(start + 5)] * 4, start=start)
        s.ingest(packet, seq, now)
    # Twelve requests in one 5-second point, one 1-minute point and one 10-minute point.
    for tier in (store.TIER_RAW, store.TIER_MINUTE, store.TIER_TEN):
        rows = s.conn.execute("SELECT COUNT(*) FROM points WHERE tier=? AND site=''", (tier,)).fetchone()[0]
        assert rows == 1
    assert queries.series(path, "", "1h", now)["totals"]["requests"] == 12
    assert queries.series(path, "", "24h", now)["totals"]["requests"] == 12
    assert queries.series(path, "", "30d", now)["totals"]["requests"] == 12


def test_backfilled_minutes_land_at_their_own_time(client_cfg, db):
    s, path = db
    now = time.time()
    old = now - 3 * 3600
    packets = packets_from(client_cfg, [log_line(old + i) for i in range(120)], force_late=True)
    assert all(p["kind"] == "late" and p["span"] == 60 for p in packets)
    for seq, packet in enumerate(packets, 1):
        s.ingest(packet, seq, now)
    assert queries.series(path, "", "1h", now)["totals"]["requests"] == 0      # nothing in the last hour
    assert queries.series(path, "", "6h", now)["totals"]["requests"] == 120    # but it is in the history


def test_the_site_menu_only_holds_sites_that_had_requests_in_the_period(client_cfg, db):
    s, path = db
    now = time.time()
    quiet = packets_from(client_cfg, [log_line(now - 3 * 3600 + i, site="quiet.example.org") for i in range(5)],
                         force_late=True)
    busy = packets_from(client_cfg, [log_line(now - 1) for _ in range(5)])
    for seq, packet in enumerate(quiet + busy, 1):
        s.ingest(packet, seq, now)
    s.flush()

    def menu(range_key):
        return [row["site"] for row in queries.sites(path, range_key, now)]

    # A site nobody asked for in the last hour is not offered for the last hour...
    assert menu("15m") == menu("1h") == ["www.example.org"]
    # ...but it is there again as soon as the period reaches back to its requests.
    assert menu("6h") == menu("30d") == ["quiet.example.org", "www.example.org"]
    # Asked without a period, the list is everything the machine is known to serve.
    assert [row["site"] for row in queries.sites(path)] == ["quiet.example.org", "www.example.org"]


def test_malformed_and_out_of_range_packets_are_refused(client_cfg, db):
    s, _ = db
    now = time.time()
    (good,) = packets_from(client_cfg, [log_line(now)])
    for change in ({"kind": "weird"}, {"start": now + 86400}, {"start": now - 90 * 86400},
                   {"span": 0}, {"sites": "nope"}, {"origins": None}):
        with pytest.raises(store.PacketError):
            s.ingest({**good, **change}, 1, now)
    # A refused packet leaves nothing behind.
    assert s.conn.execute("SELECT COUNT(*) FROM points").fetchone()[0] == 0


def test_a_flooding_address_becomes_a_finding_and_later_closes(client_cfg, server_cfg, ipdata, db):
    s, path = db
    rules = server_cfg.detection
    rules.window_minutes = 10
    rules.requests_per_minute.ip = 100
    now = time.time()
    lines = [log_line(now - 2, ip="203.0.113.99") for _ in range(4000)]
    lines += [log_line(now - 2, ip=f"192.0.2.{i}") for i in range(1, 60)]
    for seq, packet in enumerate(packets_from(client_cfg, lines), 1):
        s.ingest(packet, seq, now)
    s.flush()

    new = detect.evaluate(s, server_cfg, ipdata, now)
    by_key = {(f["level"], f["key"]): f for f in new}
    flood = by_key[("ip", "203.0.113.99")]
    fired = {hit["rule"] for hit in flood["details"]["rules"]}
    assert {"high_requests", "outsized_share"} <= fired
    # Every other address here sent one request. That is nothing to measure against,
    # so the comparison with other addresses keeps out of it.
    assert "far_above_typical" not in fired
    assert flood["severity"] in ("warning", "critical")
    assert not any(key.startswith("192.0.2.") for level, key in by_key if level == "ip")

    # Asking again does not report the same thing twice.
    assert not [f for f in detect.evaluate(s, server_cfg, ipdata, now + 30) if f["key"] == "203.0.113.99"]
    assert any(f["key"] == "203.0.113.99" and f["active"] for f in queries.findings(path, True))

    # Once the origin has been quiet for long enough, the finding closes on its own.
    later = now + (int(rules.window_minutes) + int(rules.resolve_after_minutes) + 5) * 60
    detect.evaluate(s, server_cfg, ipdata, later)
    assert not queries.findings(path, True)
    assert any(f["key"] == "203.0.113.99" for f in queries.findings(path, False))


def test_an_address_is_measured_against_a_busy_ordinary_one_not_the_median(client_cfg, server_cfg, ipdata, db):
    s, _ = db
    rules = server_cfg.detection
    rules.typical_min_requests = 50
    now = time.time()
    # Eighty addresses that came by once, twenty regulars with a dozen requests each,
    # one address with 100 requests and one with 300. The median address sent 1.
    lines = [log_line(now - 2, ip=f"192.0.2.{i}") for i in range(1, 81)]
    lines += [log_line(now - 2, ip=f"198.51.100.{i}") for i in range(1, 21) for _ in range(12)]
    lines += [log_line(now - 2, ip="203.0.113.50") for _ in range(100)]
    lines += [log_line(now - 2, ip="203.0.113.99") for _ in range(300)]
    store_lines(s, client_cfg, lines, now)

    (finding,) = detect.evaluate(s, server_cfg, ipdata, now)
    assert (finding["level"], finding["key"], finding["severity"]) == ("ip", "203.0.113.99", "warning")
    (hit,) = finding["details"]["rules"]
    # 95 % of the addresses sent 12 requests or fewer; 300 is 25 times that. The
    # address with 100 requests is 8 times a regular, which is under the limit of 10.
    assert hit == {"rule": "far_above_typical",
                   "text": "25 times as busy as a busy address here: 95% of addresses sent 12 requests or fewer"}


def test_on_a_machine_where_nobody_is_busy_there_is_nothing_to_compare_with(client_cfg, server_cfg, ipdata, db):
    s, _ = db
    now = time.time()
    lines = [log_line(now - 2, ip=f"192.0.2.{i}") for i in range(1, 201) for _ in range(1 + i % 2)]
    lines += [log_line(now - 2, ip="203.0.113.99") for _ in range(250)]
    store_lines(s, client_cfg, lines, now)
    # 250 requests where a busy address sends two is not "125 times as busy": it is
    # a quiet machine. The fixed limits and the share rule are what watch those.
    assert detect.evaluate(s, server_cfg, ipdata, now) == []
    server_cfg.detection.typical_floor = 1
    (finding,) = detect.evaluate(s, server_cfg, ipdata, now)
    assert finding["details"]["rules"][0]["text"].startswith("125 times as busy")


def test_the_busy_ordinary_address_is_found_even_after_the_quiet_ones_were_dropped(client_cfg, server_cfg, ipdata, db):
    s, _ = db
    server_cfg.tables.keep_ips_per_bucket = 20
    server_cfg.tables.keep_ips_per_site = 5
    boundary = int(time.time()) // 600 * 600
    now = boundary + 120                    # two minutes into a 10-minute period...
    then = boundary - 300                   # ...and everything happened in the one before
    lines = [log_line(then, ip=f"192.0.{i // 200}.{i % 200 + 1}") for i in range(400)]
    lines += [log_line(then, ip=f"198.51.100.{i}") for i in range(1, 16) for _ in range(10)]
    lines += [log_line(then, ip="203.0.113.99") for _ in range(500)]
    for seq, packet in enumerate(packets_from(client_cfg, lines, force_late=True), 1):
        s.ingest(packet, seq, now)
    s.flush()
    since = boundary - 600
    listed = "SELECT COUNT(DISTINCT ip) FROM ip_stats WHERE res=0"
    assert s.conn.execute(listed).fetchone()[0] == 416
    assert detect._typical(s.conn, since, 95) == 1
    # The period has closed, and only its busiest addresses are still listed: the
    # flooder, the fifteen regulars and a few others. Going by that list alone, the
    # 95th percentile would be a regular with 10 requests.
    s.maintain(now)
    assert s.conn.execute(listed).fetchone()[0] <= 30
    # But 416 addresses were counted, so the address looked for is the 21st from the
    # top, and that one sent a single request.
    assert detect._typical(s.conn, since, 95) == 1
    assert detect._typical(s.conn, since, 99) == 10         # the busiest one in a hundred is a regular


def test_a_crawler_name_from_the_wrong_network_is_counted_as_faked(client_cfg, ipdata, db):
    s, path = db
    now = time.time()
    googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    # 192.0.2.0/24 belongs to AS64500 in the test data, which is not Google.
    for seq, packet in enumerate(packets_from(client_cfg, [log_line(now, agent=googlebot)] * 20), 1):
        s.ingest(packet, seq, now)
    s.flush()
    tables = queries.tables([path], "", "1h", now, 25)
    assert tables["verdicts"]["fake"]["reqs"] == 20
    assert tables["reasons"][0]["reqs"] == 20
    (address,) = origin_list(path, ipdata, now)["rows"]
    assert (address["ip"], address["fake"], address["score"]) == ("192.0.2.10", 20, -1.0)


def test_a_chrome_that_lacks_the_headers_chrome_sends_is_counted_as_faked(client_cfg, ipdata, db):
    s, path = db
    now = time.time()
    # The log has the Sec-CH-UA fields, the request came over HTTPS, and they are empty.
    lines = [log_line(now, agent=CHROME, ip="198.51.100.9") for _ in range(8)]
    lines += [log_line(now, agent=CHROME, ip="198.51.100.10", sec_ch_ua=CHROME_HINTS,
                       sec_ch_ua_platform='"Windows"', sec_ch_ua_mobile="?0") for _ in range(5)]
    for seq, packet in enumerate(packets_from(client_cfg, lines), 1):
        s.ingest(packet, seq, now)
    s.flush()
    tables = queries.tables([path], "", "1h", now, 25)
    assert tables["verdicts"]["fake"]["reqs"] == 8
    assert tables["verdicts"]["browser"]["reqs"] == 5
    assert tables["reasons"][0]["code"] == "no-hints"
    # Each address carries a score for who was behind its requests: -1 is all faked
    # agents, +1 is all real browsers.
    scores = {row["ip"]: row["score"] for row in origin_list(path, ipdata, now)["rows"]}
    assert scores == {"198.51.100.9": -1.0, "198.51.100.10": 1.0}


# ------------------------------------------------------- the origin lists --

GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
AHREFS = "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)"


def browser_line(when, ip, **extra):
    return log_line(when, ip=ip, agent=CHROME, sec_ch_ua=CHROME_HINTS, sec_ch_ua_platform='"Windows"',
                    sec_ch_ua_mobile="?0", **extra)


def test_origins_can_be_put_in_order_four_ways(client_cfg, ipdata, db):
    s, path = db
    now = time.time()
    tool, browser, faker, crawler, small = "192.0.2.10", "198.51.100.5", "203.0.113.7", "203.0.113.8", "192.0.2.99"
    lines = (
        [log_line(now - 1, ip=tool, size=100) for _ in range(40)]                              # a script
        + [browser_line(now - 1, browser, size=5000) for _ in range(20)]                       # a real browser
        + [log_line(now - 1, ip=faker, agent=GOOGLEBOT, status=404) for _ in range(12)]        # not Google at all
        + [log_line(now - 1, ip=crawler, agent=AHREFS, status=500 if i < 5 else 200) for i in range(15)]
        + [log_line(now - 1, ip=small, agent=GOOGLEBOT, status=404) for _ in range(3)]         # too few to rank
    )
    store_lines(s, client_cfg, lines, now)

    def order(sort, descending=True, level="ips"):
        answer = origin_list(path, ipdata, now, level, sort, descending)
        return [row[queries._ORIGIN_KEY[level]] for row in answer["rows"]]

    assert order("reqs") == [tool, browser, crawler, faker, small]
    assert order("reqs", descending=False) == [small, faker, crawler, browser, tool]
    assert order("bytes")[0] == browser
    # By share of errors: all of the faker's requests failed, a third of the crawler's.
    # The other two had none, and the busier of two equals comes first. The address
    # with three requests is left out: three requests say nothing about a share.
    assert order("errors") == [faker, crawler, tool, browser]
    # By client type: browsers count +1, tools 0, bots -0.5, faked agents -1.
    assert order("types", descending=False) == [faker, crawler, tool, browser]
    assert order("types") == [browser, tool, crawler, faker]
    scores = {row["ip"]: row["score"] for row in origin_list(path, ipdata, now)["rows"]}
    assert scores == {tool: 0.0, browser: 1.0, crawler: -0.5, faker: -1.0, small: -1.0}

    assert origin_list(path, ipdata, now, sort="errors")["min_requests"] == 10
    assert origin_list(path, ipdata, now, sort="bytes")["min_requests"] == 0

    # The same orders work one level up. The faker and the crawler share a prefix:
    # 12 faked and 15 bot requests make (-12 - 7.5) / 27.
    assert order("types", descending=False, level="prefixes")[0] == "203.0.113.0/24"
    worst = origin_list(path, ipdata, now, "prefixes", "types", False)["rows"][0]
    assert worst["score"] == round(-19.5 / 27, 3) and worst["ips"] == 2
    assert order("errors", level="asns") == [64502, 64500, 64501]


def test_addresses_can_be_grouped_into_small_blocks(client_cfg, ipdata, db):
    s, path = db
    now = time.time()
    lines = (
        [log_line(now - 1, ip="192.0.2.10") for _ in range(5)]
        + [log_line(now - 1, ip="192.0.2.77", status=404) for _ in range(7)]
        + [log_line(now - 1, ip="192.0.3.1") for _ in range(2)]
        # Two addresses in the same /56, and a third in the /56 next door.
        + [log_line(now - 1, ip="2001:db8:0:1200::1") for _ in range(3)]
        + [log_line(now - 1, ip="2001:db8:0:12ff:aaaa::9", agent="python-requests/2.32.3") for _ in range(4)]
        + [log_line(now - 1, ip="2001:db8:0:1300::1")]
    )
    store_lines(s, client_cfg, lines, now)

    blocks = {row["block"]: row for row in origin_list(path, ipdata, now, "blocks")["rows"]}
    assert {name: (row["reqs"], row["ips"]) for name, row in blocks.items()} == {
        "192.0.2.0/24": (12, 2), "192.0.3.0/24": (2, 1),
        "2001:db8:0:1200::/56": (7, 2), "2001:db8:0:1300::/56": (1, 1)}
    assert blocks["192.0.2.0/24"]["e4"] == 7 and blocks["192.0.2.0/24"]["as_name"] == "EXAMPLE-ONE"
    assert blocks["2001:db8:0:1200::/56"]["agents"] == 2          # curl and python-requests
    # A block is put in order like any other origin.
    by_errors = origin_list(path, ipdata, now, "blocks", "errors")
    assert [row["block"] for row in by_errors["rows"]] == ["192.0.2.0/24"]


PYTHON = "python-requests/2.32.3"


def zoom(clients, ipdata, now, focus, site=""):
    """What the dashboard shows when it is zoomed in on one origin or user agent."""
    if isinstance(clients, str):
        clients = [("id1", "web1", clients)]
    return queries.focus_activity(clients, site, "1h", now, queries.parse_focus(focus), 25, ipdata)


def zoom_list(path, ipdata, now, focus, level="ips", site=""):
    paths = path if isinstance(path, list) else [path]
    return queries.origins(paths, site, "1h", now, level, "reqs", True, 25, ipdata, queries.parse_focus(focus))


def test_zooming_in_on_an_origin_shows_only_what_it_did(client_cfg, ipdata, db):
    s, path = db
    now = time.time()
    script, reader, faker = "192.0.2.10", "192.0.2.77", "203.0.113.7"
    lines = (
        [log_line(now - 1, ip=script, size=100) for _ in range(40)]
        + [log_line(now - 1, ip=script, agent=PYTHON, status=404, site="other.example.org") for _ in range(5)]
        + [browser_line(now - 1, reader, size=5000) for _ in range(10)]
        + [log_line(now - 1, ip=faker, agent=GOOGLEBOT) for _ in range(12)]
    )
    store_lines(s, client_cfg, lines, now)

    one = zoom(path, ipdata, now, f"ip:{script}")
    assert (one["totals"]["reqs"], one["totals"]["e4"], one["totals"]["tool"]) == (45, 5, 45)
    assert one["all"]["reqs"] == 67                      # what it is a share of
    assert one["about"] == {"prefix": "192.0.2.0/24", "block": "192.0.2.0/24", "known": "",
                            "asn": 64500, "as_name": "EXAMPLE-ONE"}
    # Over time, in the 10-minute steps the tallies are kept in.
    assert one["step"] == 600 and len(one["t"]) == len(one["series"]["rpm"]) and sum(one["series"]["reqs"]) == 45
    # Which user agents it sent, and where.
    assert [(row["ua"], row["verdict"], row["reqs"], row["e4"]) for row in one["agents"]] == [
        ("curl/8.5.0", "tool", 40, 0), (PYTHON, "tool", 5, 5)]
    assert [(row["site"], row["reqs"]) for row in one["sites"]] == [("www.example.org", 40), ("other.example.org", 5)]
    # The Site menu narrows it further.
    assert zoom(path, ipdata, now, f"ip:{script}", site="other.example.org")["totals"]["reqs"] == 5

    # One level up: the prefix both addresses are in, and the addresses it is made of.
    prefix = zoom(path, ipdata, now, "prefix:192.0.2.0/24")
    assert (prefix["totals"]["reqs"], prefix["totals"]["browser"], prefix["about"]["asn"]) == (55, 10, 64500)
    assert {row["ua"] for row in prefix["agents"]} == {"curl/8.5.0", PYTHON, CHROME}
    members = zoom_list(path, ipdata, now, "prefix:192.0.2.0/24")
    assert [(row["ip"], row["reqs"]) for row in members["rows"]] == [(script, 45), (reader, 10)]
    assert members["total"]["reqs"] == 55                # shares are of the prefix, not of everything
    assert [row["prefix"] for row in zoom_list(path, ipdata, now, "asn:64500", "prefixes")["rows"]] == ["192.0.2.0/24"]
    assert zoom(path, ipdata, now, "asn:64500")["totals"]["reqs"] == 55
    assert zoom(path, ipdata, now, "block:192.0.2.0/24")["totals"]["reqs"] == 55
    # A single address has no list of networks to show.
    assert zoom_list(path, ipdata, now, f"ip:{script}", "asns")["rows"] == []
    # Something that never sent a request is simply empty.
    nobody = zoom(path, ipdata, now, "ip:198.51.100.200")
    assert nobody["totals"] is None and nobody["agents"] == [] and sum(nobody["series"]["reqs"]) == 0


def test_zooming_in_on_a_user_agent_shows_who_sends_it(client_cfg, ipdata, db):
    s, path = db
    now = time.time()
    lines = (
        [log_line(now - 1, ip="203.0.113.7", agent=GOOGLEBOT, status=404) for _ in range(12)]
        + [log_line(now - 1, ip="203.0.113.8", agent=GOOGLEBOT) for _ in range(4)]
        + [log_line(now - 1, ip="192.0.2.10", agent=GOOGLEBOT) for _ in range(2)]
        + [log_line(now - 1, ip="192.0.2.10") for _ in range(30)]
        + [log_line(now - 1, ip="198.51.100.5", agent=PYTHON) for _ in range(3)]
    )
    store_lines(s, client_cfg, lines, now)

    one = zoom(path, ipdata, now, "ua:" + GOOGLEBOT)
    # None of these networks is Google's, so every one of its requests counts as faked.
    assert (one["totals"]["reqs"], one["totals"]["fake"], one["totals"]["e4"], one["totals"]["score"]) == (18, 18, 12, -1.0)
    assert [(row["ua"], row["verdict"], row["reqs"]) for row in one["agents"]] == [(GOOGLEBOT, "fake", 18)]
    assert one["agents"][0]["reason"] and one["about"]["agent"] == one["agents"][0]["agent"]
    senders = zoom_list(path, ipdata, now, "ua:" + GOOGLEBOT)
    assert [(row["ip"], row["reqs"], row["fake"], row["e4"]) for row in senders["rows"]] == [
        ("203.0.113.7", 12, 12, 12), ("203.0.113.8", 4, 4, 0), ("192.0.2.10", 2, 2, 0)]
    assert senders["total"]["reqs"] == 18
    networks = zoom_list(path, ipdata, now, "ua:" + GOOGLEBOT, "asns")["rows"]
    assert [(row["asn"], row["reqs"], row["prefixes"], row["ips"]) for row in networks] == [(64502, 16, 1, 2), (64500, 2, 1, 1)]
    assert [row["block"] for row in zoom_list(path, ipdata, now, "ua:" + GOOGLEBOT, "blocks")["rows"]] == [
        "203.0.113.0/24", "192.0.2.0/24"]

    # By what Churn reads a string as, instead of by the exact string: the two tools
    # in these logs, each with the address that used it.
    names = {row["agent"] for row in queries.tables([path], "", "1h", now, 25)["agents"] if row["verdict"] == "tool"}
    assert len(names) == 2
    for name in names:
        curl = zoom(path, ipdata, now, "agent:" + name)
        (sender,) = zoom_list(path, ipdata, now, "agent:" + name)["rows"]
        assert curl["totals"]["reqs"] == sender["reqs"] == curl["agents"][0]["reqs"]
        assert sender["ip"] == ("192.0.2.10" if curl["totals"]["reqs"] == 30 else "198.51.100.5")


def test_zooming_in_across_machines_says_which_machines_saw_it(tmp_path, client_cfg, server_cfg, ipdata, db):
    first, path_one = db
    path_two = str(tmp_path / "second.sqlite")
    second = store.ClientStore(path_two, server_cfg, ipdata, useragents.UAClassifier())
    now = time.time()
    try:
        store_lines(first, client_cfg, [log_line(now - 1, ip="192.0.2.10") for _ in range(6)]
                    + [log_line(now - 1, ip="198.51.100.5") for _ in range(9)], now)
        store_lines(second, client_cfg, [log_line(now - 1, ip="192.0.2.10", agent=PYTHON, status=500)
                                         for _ in range(20)], now)
    finally:
        second.close()
    clients = [("id1", "web1", path_one), ("id2", "web2", path_two), ("id3", "gone", str(tmp_path / "none.sqlite"))]

    one = zoom(clients, ipdata, now, "ip:192.0.2.10")
    assert (one["totals"]["reqs"], one["totals"]["e5"], one["all"]["reqs"]) == (26, 20, 35)
    assert [(row["name"], row["reqs"]) for row in one["machines"]] == [("web2", 20), ("web1", 6)]
    assert [(row["ua"], row["reqs"]) for row in one["agents"]] == [(PYTHON, 20), ("curl/8.5.0", 6)]
    senders = zoom_list([path_one, path_two], ipdata, now, "ua:curl/8.5.0")
    assert [(row["ip"], row["reqs"]) for row in senders["rows"]] == [("198.51.100.5", 9), ("192.0.2.10", 6)]


def test_a_closed_period_keeps_its_busiest_pairs_and_some_of_everything_listed(client_cfg, server_cfg, ipdata, db):
    s, path = db
    server_cfg.tables.keep_pairs_per_bucket = 4
    server_cfg.tables.keep_agents_per_site = 6
    now = time.time()
    then = (int(now) // 600 - 3) * 600 + 30          # well inside a 10-minute period that is over
    # One address that tries twelve user agents, 1 to 12 requests with each, and five
    # addresses that stick to one user agent and use it more often.
    lines = [log_line(then, ip="192.0.2.10", agent=f"probe/{i}.0") for i in range(12) for _ in range(i + 1)]
    for n in range(5):
        lines += [log_line(then, ip=f"198.51.100.{n + 1}", agent=f"fetcher/{n}.0") for _ in range(20)]
    for seq, packet in enumerate(packets_from(client_cfg, lines, force_late=True), 1):
        s.ingest(packet, seq, now)
    s.flush()
    count = "SELECT COUNT(*) FROM pair_stats WHERE res=0"
    assert s.conn.execute(count).fetchone()[0] == 17
    s.maintain(now)
    # Four pairs for being the busiest, the fifth fetcher because its address is still
    # in the address list, and of the prober's twelve the three it used most.
    kept = s.conn.execute("SELECT ip, COUNT(*), SUM(reqs) FROM pair_stats WHERE res=0 GROUP BY ip ORDER BY ip").fetchall()
    assert kept == [("192.0.2.10", 3, 12 + 11 + 10)] + [(f"198.51.100.{n + 1}", 1, 20) for n in range(5)]
    # The address list still knows all it did; only the detail is trimmed.
    one = zoom(path, ipdata, now, "ip:192.0.2.10")
    assert one["totals"]["reqs"] == 78
    assert [(row["ua"], row["reqs"]) for row in one["agents"]] == [("probe/11.0", 12), ("probe/10.0", 11), ("probe/9.0", 10)]


def test_zooming_in_lists_the_paths_that_were_asked_for(tmp_path, client_cfg, server_cfg, ipdata, db):
    s, path = db
    now = time.time()
    scraper, reader = "192.0.2.10", "192.0.2.77"
    lines = (
        [log_line(now - 1, ip=scraper, uri="/search", size=200, duration=4000) for _ in range(6)]
        + [log_line(now - 1, ip=scraper, uri="/login", status=403) for _ in range(3)]
        + [log_line(now - 1, ip=scraper, uri="/search", agent=PYTHON, site="other.example.org") for _ in range(2)]
        + [browser_line(now - 1, reader, uri="/") for _ in range(4)]
        + [browser_line(now - 1, reader, uri="/search")]
    )
    store_lines(s, client_cfg, lines, now)

    def asked(focus, site=""):
        return [(row["uri"], row["reqs"], row["errs"]) for row in zoom(path, ipdata, now, focus, site)["paths"]]

    assert asked(f"ip:{scraper}") == [("/search", 8, 0), ("/login", 3, 3)]
    assert asked(f"ip:{scraper}", site="other.example.org") == [("/search", 2, 0)]
    first = zoom(path, ipdata, now, f"ip:{scraper}")["paths"][0]
    assert (first["bytes"], first["avg_ms"]) == (6 * 200 + 2 * 1000, round((6 * 4000 + 2 * 1500) / 8 / 1000, 2))
    # A prefix, a network or a block adds its addresses up...
    for wider in ("prefix:192.0.2.0/24", "asn:64500", "block:192.0.2.0/24"):
        assert asked(wider) == [("/search", 9, 0), ("/", 4, 0), ("/login", 3, 3)], wider
    # ...and a user agent has paths of its own, whoever sent it.
    assert asked("ua:" + PYTHON) == [("/search", 2, 0)]
    assert asked("ua:" + CHROME) == [("/", 4, 0), ("/search", 1, 0)]

    # Across machines the same path is one row.
    path_two = str(tmp_path / "second.sqlite")
    second = store.ClientStore(path_two, server_cfg, ipdata, useragents.UAClassifier())
    try:
        store_lines(second, client_cfg, [log_line(now - 1, ip=scraper, uri="/login", status=403)] * 5, now)
    finally:
        second.close()
    both = zoom([("id1", "web1", path), ("id2", "web2", path_two)], ipdata, now, f"ip:{scraper}")
    assert [(row["uri"], row["reqs"]) for row in both["paths"]] == [("/login", 8), ("/search", 8)]


def test_a_client_from_before_paths_were_reported_is_still_understood(client_cfg, ipdata, db):
    s, path = db
    now = time.time()
    packets = packets_from(client_cfg, [log_line(now - 1, uri="/old") for _ in range(4)])
    for seq, packet in enumerate(packets, 1):
        del packet["paths"], packet["path_names"]
        s.ingest(wire.unpack(wire.pack(packet), 1 << 24), seq, now)
    s.flush()
    one = zoom(path, ipdata, now, "ip:192.0.2.10")
    assert one["totals"]["reqs"] == 4 and one["paths"] == [] and len(one["agents"]) == 1
    # Nor does a list that makes no sense do any harm.
    (packet,) = packets_from(client_cfg, [log_line(now - 1, uri="/new")])
    packet["paths"] += [[99, "192.0.2.10", 0, 0, 1, 1, 1, 0], [0, "192.0.2.10", 0, 99, 1, 1, 1, 0], "nonsense", [0, "", 0, 0, 1, 1, 1, 0]]
    s.ingest(wire.unpack(wire.pack(packet), 1 << 24), 9, now)
    s.flush()
    assert [(row["uri"], row["reqs"]) for row in zoom(path, ipdata, now, "ip:192.0.2.10")["paths"]] == [("/new", 1)]


def test_a_closed_period_keeps_its_busiest_paths_and_one_for_every_listed_address(client_cfg, server_cfg, ipdata, db):
    s, path = db
    server_cfg.tables.keep_paths_per_bucket = 3
    now = time.time()
    then = (int(now) // 600 - 3) * 600 + 30
    # A crawler that walks ten pages, asking for page i a total of i + 1 times, and
    # four addresses that each ask for one page of their own, twice.
    lines = [log_line(then, ip="192.0.2.10", uri=f"/page/{i}") for i in range(10) for _ in range(i + 1)]
    for n in range(4):
        lines += [log_line(then, ip=f"198.51.100.{n + 1}", uri=f"/own/{n}") for _ in range(2)]
    for seq, packet in enumerate(packets_from(client_cfg, lines, force_late=True), 1):
        s.ingest(packet, seq, now)
    s.flush()
    assert s.conn.execute("SELECT COUNT(*) FROM path_stats WHERE res=0").fetchone()[0] == 14
    s.maintain(now)
    kept = s.conn.execute("SELECT ip, COUNT(*), SUM(reqs) FROM path_stats WHERE res=0 GROUP BY ip ORDER BY ip").fetchall()
    # The three busiest rows are the crawler's; every other address keeps its one path.
    assert kept == [("192.0.2.10", 3, 10 + 9 + 8)] + [(f"198.51.100.{n + 1}", 1, 2) for n in range(4)]
    crawler = zoom(path, ipdata, now, "ip:192.0.2.10")
    assert crawler["totals"]["reqs"] == 55                       # the address list still has all of it
    assert [(row["uri"], row["reqs"]) for row in crawler["paths"]] == [("/page/9", 10), ("/page/8", 9), ("/page/7", 8)]


def test_a_database_from_before_pairs_is_brought_up_to_date(tmp_path, client_cfg, server_cfg, ipdata):
    import sqlite3
    path = str(tmp_path / "old.sqlite")
    old = sqlite3.connect(path)
    old.execute("""CREATE TABLE ua_stats (
        res INTEGER NOT NULL, bucket INTEGER NOT NULL, site TEXT NOT NULL, ua TEXT NOT NULL,
        verdict INTEGER NOT NULL, reason INTEGER NOT NULL, family TEXT NOT NULL DEFAULT '', agent TEXT NOT NULL DEFAULT '',
        reqs INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
        UNIQUE (res, bucket, site, ua, verdict, reason))""")
    now = time.time()
    old.execute("INSERT INTO ua_stats VALUES (0, ?, 'www.example.org', 'curl/8.5.0', 2, -1, 'curl', 'curl 8.5', 7, 700)",
                (int(now) // 600 * 600,))
    old.commit()
    old.close()
    # Until its machine sends something, the old file is read as it is: no pairs yet.
    assert zoom_list(path, ipdata, now, "ua:curl/8.5.0")["rows"] == []
    assert zoom(path, ipdata, now, "ua:curl/8.5.0")["totals"] is None

    s = store.ClientStore(path, server_cfg, ipdata, useragents.UAClassifier())
    try:
        store_lines(s, client_cfg, [log_line(now - 1, status=404) for _ in range(3)], now)
    finally:
        s.close()
    one = zoom(path, ipdata, now, "ua:curl/8.5.0")
    assert (one["totals"]["reqs"], one["totals"]["e4"]) == (10, 3)       # the old 7 and the new 3
    assert [(row["ip"], row["reqs"]) for row in zoom_list(path, ipdata, now, "ua:curl/8.5.0")["rows"]] == [("192.0.2.10", 3)]


@pytest.mark.parametrize("text", ["asn:64500", "asn:0", "prefix:192.0.2.0/24", "block:2001:db8:0:1200::/56",
                                  "ip:192.0.2.10", "ua:", "ua:curl/8.5.0", "agent:Chrome 120", "prefix:invalid"])
def test_a_filter_is_a_kind_and_a_key(text):
    assert queries.parse_focus(text).text == text


@pytest.mark.parametrize("text", ["192.0.2.10", "city:Paris", "asn:google", "asn:99999999999", "prefix:somewhere",
                                  "block:192.0.2.0/99", "ip:", "ip:" + "1" * 65, "agent:", "ua:" + "x" * 301])
def test_anything_else_is_not_a_filter(text):
    with pytest.raises(ValueError):
        queries.parse_focus(text)


def test_across_machines_an_origin_is_judged_on_everything_it_did(tmp_path, client_cfg, server_cfg, ipdata, db):
    one, path_one = db
    path_two = str(tmp_path / "two.sqlite")
    two = store.ClientStore(path_two, server_cfg, ipdata, useragents.UAClassifier())
    now = time.time()
    shared = "203.0.113.50"
    try:
        # On the first machine the address gets nothing but errors.
        store_lines(one, client_cfg, [log_line(now - 1, ip=shared, status=404) for _ in range(20)]
                    + [log_line(now - 1, ip="203.0.113.51")], now)
        # On the second it is a busy, well-behaved visitor, and sixteen others stand
        # out there instead. With a list of two, the second machine never names it.
        noisy = [f"198.51.100.{i}" for i in range(1, 17)]
        store_lines(two, client_cfg, [log_line(now - 1, ip=shared) for _ in range(200)]
                    + [log_line(now - 1, ip="203.0.113.52")]
                    + [log_line(now - 1, ip=ip, status=404) for ip in noisy for _ in range(10)], now)
    finally:
        two.close()
    both = [path_one, path_two]

    alone = origin_list(path_one, ipdata, now, sort="errors", top_n=2)["rows"][0]
    assert (alone["ip"], alone["reqs"], alone["e4"]) == (shared, 20, 20)
    # Together: 20 errors in 220 requests is 9 %, far behind the sixteen at 100 %.
    together = origin_list(both, ipdata, now, sort="errors", top_n=2)
    assert [row["ip"] for row in together["rows"]] == sorted(noisy)[:2]      # equals: in name order
    assert together["total"]["reqs"] == 21 + 201 + 160
    busiest = origin_list(both, ipdata, now, top_n=2)["rows"][0]
    assert (busiest["ip"], busiest["reqs"], busiest["e4"]) == (shared, 220, 20)

    # Three different addresses of that /24 were seen, one of them on both machines,
    # and both machines saw the same single prefix of the network.
    block = origin_list(both, ipdata, now, "blocks", top_n=2)["rows"][0]
    assert (block["block"], block["reqs"], block["ips"]) == ("203.0.113.0/24", 222, 3)
    network = origin_list(both, ipdata, now, "asns", top_n=2)["rows"][0]
    assert (network["asn"], network["reqs"], network["prefixes"]) == (64502, 222, 1)


# --------------------------------------------------------------- the pool --

class QuietNotifier:
    def __init__(self):
        self.sent = []

    def notify(self, name, findings):
        self.sent.append((name, findings))


@pytest.fixture
def pool(tmp_path, server_cfg, ipdata):
    reg = registry.Registry(str(tmp_path / "registry.json"), 10, 7)
    live = ingest.LiveState()
    p = ingest.IngestPool(server_cfg, reg, ipdata, live, QuietNotifier())
    yield p, reg, live
    for stores in p.stores:
        for s in stores.values():
            s.close()


def send(pool, key, packet, seq=None, sign_with=None):
    """Runs one packet through the worker's handler, the way a worker thread would."""
    cid = wire.client_id(key)
    seq = seq if seq is not None else int(time.time() * 1000)
    body = wire.pack(packet)
    signature = wire.sign(sign_with or key, wire.PATH_DATA, seq, body)
    pool._handle(pool._shard(cid), useragents.UAClassifier(), cid, seq, signature, body)
    return seq


def stored_requests(pool, cid) -> int:
    path = pool.db_path(cid)
    # A client that never had anything stored has no file, and so no totals at all.
    totals = queries.series(path, "", "1h", time.time())["totals"] or {}
    return totals.get("requests", 0)


def test_nothing_is_stored_for_a_client_nobody_approved(pool, client_cfg):
    p, reg, live = pool
    key = wire.generate_key()
    cid = wire.client_id(key)
    (packet,) = packets_from(client_cfg, [log_line(time.time())] * 3)

    send(p, key, packet)                                    # unknown to the server
    reg.register(cid, wire.public_pem(key), {"name": "web1"}, "192.0.2.1")
    send(p, key, packet)                                    # known, but still pending
    assert stored_requests(p, cid) == 0

    reg.set_status(cid, registry.APPROVED, "admin")
    send(p, key, packet)
    assert stored_requests(p, cid) == 3

    reg.set_status(cid, registry.SUSPENDED, "admin")
    send(p, key, packet)
    assert stored_requests(p, cid) == 3                     # suspended: refused, old data kept


def test_forged_replayed_and_stale_packets_are_dropped(pool, client_cfg):
    p, reg, live = pool
    key = wire.generate_key()
    cid = wire.client_id(key)
    reg.register(cid, wire.public_pem(key), {"name": "web1"}, "192.0.2.1")
    reg.set_status(cid, registry.APPROVED, "admin")
    (packet,) = packets_from(client_cfg, [log_line(time.time())] * 3)

    # Signed by somebody else's key, under this client's id.
    send(p, key, packet, sign_with=wire.generate_key())
    assert stored_requests(p, cid) == 0
    assert live.snapshot(cid)["reject_reason"] == "bad signature"

    seq = send(p, key, packet)
    assert stored_requests(p, cid) == 3
    # The very same request again, and one with an older sequence number.
    send(p, key, packet, seq=seq)
    send(p, key, packet, seq=seq - 1)
    assert stored_requests(p, cid) == 3

    # A correctly signed packet that claims to have been sent an hour ago.
    send(p, key, packet, seq=seq - 3600 * 1000)
    send(p, key, packet, seq=seq + 3600 * 1000)
    assert stored_requests(p, cid) == 3
    assert "clock" in live.snapshot(cid)["reject_reason"]

    send(p, key, packet, seq=seq + 1)
    assert stored_requests(p, cid) == 6


def test_removing_a_client_can_keep_or_delete_its_file(pool, client_cfg):
    import os
    p, reg, live = pool
    key = wire.generate_key()
    cid = wire.client_id(key)
    reg.register(cid, wire.public_pem(key), {"name": "web1"}, "192.0.2.1")
    reg.set_status(cid, registry.APPROVED, "admin")
    (packet,) = packets_from(client_cfg, [log_line(time.time())])
    send(p, key, packet)
    path = p.db_path(cid)

    p._forget(p._shard(cid), cid, purge=False)
    assert os.path.exists(path)
    p._forget(p._shard(cid), cid, purge=True)
    assert not os.path.exists(path) and not os.path.exists(path + "-wal")
