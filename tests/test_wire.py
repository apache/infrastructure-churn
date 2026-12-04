"""Keys, signatures and packet encoding."""

import os
import stat

import pytest

from churn import wire


def test_signature_round_trip_and_tampering():
    key = wire.generate_key()
    public = wire.load_public_key(wire.public_pem(key))
    body = wire.pack({"hello": "world"})
    signature = wire.sign(key, wire.PATH_DATA, 1234, body)

    assert wire.verify(public, wire.PATH_DATA, 1234, body, signature)
    # Each part of what is signed matters: the path, the sequence number and the body.
    assert not wire.verify(public, wire.PATH_REGISTER, 1234, body, signature)
    assert not wire.verify(public, wire.PATH_DATA, 1235, body, signature)
    assert not wire.verify(public, wire.PATH_DATA, 1234, body + b"x", signature)
    assert not wire.verify(public, wire.PATH_DATA, 1234, body, "not base64 at all")


def test_signature_from_another_key_is_refused():
    body = b"payload"
    signature = wire.sign(wire.generate_key(), wire.PATH_DATA, 1, body)
    other = wire.generate_key().public_key()
    assert not wire.verify(other, wire.PATH_DATA, 1, body, signature)


def test_key_is_p384():
    assert wire.generate_key().curve.name == "secp384r1"


def test_client_id_is_stable_and_derived_from_the_public_key():
    key = wire.generate_key()
    cid = wire.client_id(key)
    assert len(cid) == 64 and int(cid, 16) >= 0
    assert cid == wire.client_id(key.public_key())
    assert cid == wire.client_id(wire.load_public_key(wire.public_pem(key)))
    assert cid != wire.client_id(wire.generate_key())
    assert wire.fingerprint(cid).replace(":", "") == cid[:16]


def test_key_file_is_created_once_and_private(tmp_path):
    path = str(tmp_path / "data" / "client.key")
    key, created = wire.load_or_create_key(path)
    assert created
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    again, created_again = wire.load_or_create_key(path)
    assert not created_again
    assert wire.client_id(again) == wire.client_id(key)


def test_pack_unpack_and_size_limit():
    payload = {"sites": {"a": 1}, "text": "ærø " * 100}
    body = wire.pack(payload)
    assert wire.unpack(body, 1 << 20) == payload
    with pytest.raises(ValueError):
        wire.unpack(wire.pack({"x": "y" * 100000}), 1000)
    with pytest.raises(ValueError):
        wire.unpack(wire.pack([1, 2, 3]), 1000)     # a list is not a packet


def test_histogram_buckets_grow_and_percentiles_follow():
    indexes = [wire.hist_index(us) for us in (1, 100, 1000, 10_000, 1_000_000, 10**12)]
    assert indexes == sorted(indexes)
    assert indexes[0] == 0 and indexes[-1] == wire.HIST_BUCKETS - 1

    hist = [0] * wire.HIST_BUCKETS
    for _ in range(90):
        hist[wire.hist_index(2_000)] += 1         # 2 ms
    for _ in range(10):
        hist[wire.hist_index(900_000)] += 1       # 0.9 s
    median = wire.hist_percentile(hist, 0.5)
    p99 = wire.hist_percentile(hist, 0.99)
    assert 1_000 <= median <= 4_000
    assert 500_000 <= p99 <= 1_600_000
    assert wire.hist_percentile([0] * wire.HIST_BUCKETS, 0.5) is None
