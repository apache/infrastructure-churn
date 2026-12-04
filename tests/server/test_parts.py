"""The smaller pieces of the server: sketches, prefix rules, the registry, user agents."""

import pytest

from churn import wire
from churn.server import asn, registry, useragents
from churn.server.sketch import Sketch, ip_hash


# ------------------------------------------------------------------- sketch --

def hashes(start: int, count: int):
    return [ip_hash(f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}") for i in range(start, start + count)]


def test_small_sets_are_counted_exactly():
    sketch = Sketch()
    sketch.update(hashes(0, 30))
    sketch.update(hashes(10, 10))       # all of these were seen already
    assert sketch.count() == 30


def test_large_sets_are_estimated_within_a_few_percent():
    sketch = Sketch()
    sketch.update(hashes(0, 20000))
    assert abs(sketch.count() - 20000) / 20000 < 0.15


def test_merging_counts_the_union_not_the_sum():
    a, b = Sketch(), Sketch()
    a.update(hashes(0, 6000))
    b.update(hashes(3000, 6000))        # half of these overlap with a
    a.merge(b)
    assert abs(a.count() - 9000) / 9000 < 0.15

    small, other = Sketch(), Sketch()
    small.update(hashes(0, 10))
    other.update(hashes(5, 10))
    small.merge(other)
    assert small.count() == 15


def test_sketch_survives_storage():
    for size in (5, 5000):
        sketch = Sketch()
        sketch.update(hashes(0, size))
        restored = Sketch.load(sketch.dump())
        assert restored.count() == sketch.count()
        restored.merge(sketch)
        assert restored.count() == sketch.count()


# ----------------------------------------------------------------- prefixes --

def test_absurdly_wide_ipv4_announcements_are_not_believed():
    # The case sg2.py documents: AS32653 announcing 128.0.0.0/2, a quarter of the internet.
    assert not asn.prefix_is_plausible("128.0.0.0/2", 8)
    assert not asn.prefix_is_plausible("0.0.0.0/0", 8)
    assert asn.prefix_is_plausible("17.0.0.0/8", 8)
    assert asn.prefix_is_plausible("66.249.64.0/20", 8)
    # The limit is about IPv4. IPv6 blocks are judged differently.
    assert asn.prefix_is_plausible("2a01:4f8::/32", 8)


def test_unrouted_addresses_get_a_small_block_of_their_own():
    assert asn.fallback_prefix("203.0.113.77") == "203.0.113.0/24"
    assert asn.fallback_prefix("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64"


def test_addresses_are_grouped_by_their_24_or_56():
    assert asn.address_block("203.0.113.77") == "203.0.113.0/24"
    assert asn.address_block("203.0.113.255") == "203.0.113.0/24"
    assert asn.address_block("2001:db8:1:2ff:3:4:5:6") == "2001:db8:1:200::/56"
    assert asn.address_block("2001:db8:1:300::1") == "2001:db8:1:300::/56"
    # Whatever a log line claims to be an address, the grouping must not fall over it.
    assert asn.address_block("not an address") == "invalid"
    assert asn.address_block("") == "invalid"


def test_private_addresses_are_recognised():
    for address in ("10.1.2.3", "192.168.0.9", "127.0.0.1", "::1", "fe80::1"):
        assert asn.is_local(address)
    for address in ("8.8.8.8", "2a01:4f8::1"):
        assert not asn.is_local(address)


# ----------------------------------------------------------------- registry --

def new_client():
    key = wire.generate_key()
    return wire.client_id(key), wire.public_pem(key)


def test_a_new_client_waits_until_somebody_approves_it(tmp_path):
    reg = registry.Registry(str(tmp_path / "registry.json"), max_pending=10, pending_expire_days=7)
    cid, pem = new_client()
    record = reg.register(cid, pem, {"name": "web1", "version": "0.1.0"}, "192.0.2.1")
    assert record["status"] == registry.PENDING
    assert reg.approved_ids() == []
    assert not reg.claim_backfill(cid)          # no backfill before approval

    reg.set_status(cid, registry.APPROVED, "admin")
    assert reg.status(cid) == registry.APPROVED
    assert reg.get(cid)["approved_by"] == "admin"
    # The backfill permission is handed out exactly once.
    assert reg.claim_backfill(cid)
    assert not reg.claim_backfill(cid)


def test_registering_again_does_not_change_a_decision(tmp_path):
    reg = registry.Registry(str(tmp_path / "registry.json"), 10, 7)
    cid, pem = new_client()
    reg.register(cid, pem, {"name": "web1"}, "192.0.2.1")
    reg.set_status(cid, registry.DENIED, "admin")
    assert reg.register(cid, pem, {"name": "web1"}, "192.0.2.1")["status"] == registry.DENIED
    assert [r["id"] for r in reg.by_status(registry.DENIED)] == [cid]


def test_registry_is_remembered_across_restarts(tmp_path):
    path = str(tmp_path / "registry.json")
    reg = registry.Registry(path, 10, 7)
    cid, pem = new_client()
    reg.register(cid, pem, {"name": "web1"}, "192.0.2.1")
    reg.set_status(cid, registry.APPROVED, "admin")
    reg.set_label(cid, "The big web server")
    reg.save(force=True)

    again = registry.Registry(path, 10, 7)
    assert again.status(cid) == registry.APPROVED
    assert registry.display_name(again.get(cid)) == "The big web server"
    assert wire.client_id(again.public_key(cid)) == cid


def test_suspended_clients_keep_their_data_on_the_list(tmp_path):
    reg = registry.Registry(str(tmp_path / "registry.json"), 10, 7)
    cid, pem = new_client()
    reg.register(cid, pem, {"name": "web1"}, "192.0.2.1")
    reg.set_status(cid, registry.APPROVED, "admin")
    reg.set_status(cid, registry.SUSPENDED, "admin")
    assert reg.status(cid) == registry.SUSPENDED
    assert reg.approved_ids() == [cid]          # still shown, still queryable
    reg.remove(cid, "admin")
    assert reg.get(cid) is None


def test_the_waiting_room_has_a_limit(tmp_path):
    reg = registry.Registry(str(tmp_path / "registry.json"), max_pending=3, pending_expire_days=7)
    for _ in range(3):
        reg.register(*new_client(), {"name": "x"}, "192.0.2.1")
    with pytest.raises(OverflowError):
        reg.register(*new_client(), {"name": "x"}, "192.0.2.1")


# -------------------------------------------------------------- user agents --

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/{v}.0.0.0 Safari/537.36")


@pytest.fixture
def classifier():
    return useragents.UAClassifier()


def current_chrome(classifier) -> int:
    return classifier.chrome_now


def kind(result) -> str:
    return useragents.VERDICTS[result[3]]


def test_tools_and_bots_that_say_what_they_are(classifier):
    assert kind(classifier.classify("curl/8.5.0")) == "tool"
    assert kind(classifier.classify("python-requests/2.32.3")) == "tool"
    assert kind(classifier.classify("Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)")) == "bot"


def test_a_browser_with_matching_client_hints_is_a_browser(classifier):
    version = current_chrome(classifier)
    hints = f'"Chromium";v="{version}", "Google Chrome";v="{version}", "Not.A/Brand";v="99"'
    result = classifier.classify(CHROME.format(v=version), hints, True, '"Windows"', "?0")
    assert kind(result) == "browser"


def test_chrome_without_the_headers_chrome_always_sends_gets_a_reason(classifier):
    version = current_chrome(classifier)
    result = classifier.classify(CHROME.format(v=version), "-", True, "-", "-")
    # The classifier reports "claims to be a browser" together with what contradicts
    # it. The store turns that pair into the faked verdict (see test_pipeline).
    assert kind(result) == "browser"
    assert useragents.REASONS[result[4]][0] == "no-hints"
    # Over plain HTTP Chrome sends no hints either, so there it proves nothing.
    assert classifier.classify(CHROME.format(v=version), "-", False, "-", "-")[4] == -1


def test_versions_from_the_future_and_the_distant_past_get_a_reason(classifier):
    version = current_chrome(classifier)
    future = classifier.classify(CHROME.format(v=version + 40), None)
    ancient = classifier.classify(CHROME.format(v=version - 90), None)
    assert useragents.REASONS[future[4]][0] == "future"
    assert useragents.REASONS[ancient[4]][0] == "outdated"


def test_no_hint_checks_when_the_log_has_no_hint_fields(classifier):
    version = current_chrome(classifier)
    # hints=None means the log format does not record Sec-CH-UA at all.
    assert kind(classifier.classify(CHROME.format(v=version), None)) == "browser"


def test_declared_crawlers_name_the_networks_they_must_come_from(classifier):
    result = classifier.classify("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
    assert kind(result) == "bot"
    assert 15169 in result[5]                       # Google's AS; the server checks the origin


def test_distinct_agent_estimate():
    assert useragents.distinct_estimate(0) == (0, False)
    assert useragents.distinct_estimate(0b111)[0] == 3
    estimate, saturated = useragents.distinct_estimate((1 << useragents.SKETCH_BITS) - 1)
    assert saturated
