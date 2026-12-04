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

    tables = queries.tables([path], "", "1h", now, 25, ipdata)
    top = tables["ips"][0]
    assert (top["ip"], top["reqs"], top["asn"], top["prefix"]) == ("192.0.2.10", 30, 64500, "192.0.2.0/24")
    assert top["as_name"] == "EXAMPLE-ONE" and top["tool"] == 30
    assert {row["prefix"]: row["reqs"] for row in tables["prefixes"]} == {"192.0.2.0/24": 40, "198.51.100.0/24": 5}
    assert {row["asn"]: row["reqs"] for row in tables["asns"]} == {64500: 40, 64501: 5}
    assert tables["verdicts"]["tool"]["reqs"] == 35 and tables["verdicts"]["browser"]["reqs"] == 10
    assert tables["uris"][0]["uri"] == "/index.html"

    only_other = queries.tables([path], "other.example.org", "1h", now, 25, ipdata)
    assert [row["ip"] for row in only_other["ips"]] == ["198.51.100.5"]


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
    assert {"high_requests", "outsized_share", "far_above_typical"} <= fired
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


def test_a_crawler_name_from_the_wrong_network_is_counted_as_faked(client_cfg, ipdata, db):
    s, path = db
    now = time.time()
    googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    # 192.0.2.0/24 belongs to AS64500 in the test data, which is not Google.
    for seq, packet in enumerate(packets_from(client_cfg, [log_line(now, agent=googlebot)] * 20), 1):
        s.ingest(packet, seq, now)
    s.flush()
    tables = queries.tables([path], "", "1h", now, 25, ipdata)
    assert tables["verdicts"]["fake"]["reqs"] == 20
    assert tables["ips_fake"][0]["ip"] == "192.0.2.10"
    assert tables["reasons"][0]["reqs"] == 20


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
    tables = queries.tables([path], "", "1h", now, 25, ipdata)
    assert tables["verdicts"]["fake"]["reqs"] == 8
    assert tables["verdicts"]["browser"]["reqs"] == 5
    assert [row["ip"] for row in tables["ips_fake"]] == ["198.51.100.9"]
    assert tables["reasons"][0]["code"] == "no-hints"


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
