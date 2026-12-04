"""What travels between a client and the server, and how it is signed.

Every request a client makes is an HTTPS POST with a gzip-compressed JSON body and
three headers:

    X-Churn-Client      the client id: SHA-256 of the client's public key, in hex
    X-Churn-Seq         the time the packet was first sent, in milliseconds. It only
                        ever goes up for a given client, which is what lets the server
                        refuse a packet it has already seen.
    X-Churn-Signature   an ECDSA P-384 / SHA-384 signature, base64

The signature covers the request path, the sequence number and the body exactly as it
is sent (that is, the compressed bytes), so nothing between the two ends can alter a
packet or replay it against a different endpoint.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PROTOCOL = 1

PATH_REGISTER = "/api/client/register"
PATH_DATA = "/api/client/data"

HEADER_CLIENT = "X-Churn-Client"
HEADER_SEQ = "X-Churn-Seq"
HEADER_SIGNATURE = "X-Churn-Signature"

# Request duration histogram. Durations are microseconds; bucket 0 holds everything
# under 100 µs and each following bucket is 1.6 times wider than the one before,
# which reaches about two minutes in 30 buckets. The last bucket is open-ended.
HIST_BUCKETS = 30
HIST_BASE = 100.0
HIST_FACTOR = 1.6

_HIST_EDGES = [HIST_BASE * HIST_FACTOR**i for i in range(HIST_BUCKETS - 1)]


def hist_index(duration_us: int) -> int:
    """Which histogram bucket a duration falls into."""
    if duration_us < HIST_BASE:
        return 0
    # A short linear walk beats math.log for the small values that dominate real logs.
    for index, edge in enumerate(_HIST_EDGES):
        if duration_us < edge:
            return index
    return HIST_BUCKETS - 1


def hist_upper_us(index: int) -> float:
    """Upper edge of a bucket, in microseconds."""
    return _HIST_EDGES[min(index, HIST_BUCKETS - 2)]


def hist_percentile(hist: list[int], fraction: float) -> float | None:
    """Estimates a percentile in microseconds from a histogram, or None when empty.

    The answer is interpolated inside the bucket the percentile falls in, so it is
    exact to within that bucket's width (plus or minus about 25%).
    """
    total = sum(hist)
    if total <= 0:
        return None
    target = fraction * total
    seen = 0.0
    for index, count in enumerate(hist):
        if not count:
            continue
        if seen + count >= target:
            low = 0.0 if index == 0 else _HIST_EDGES[index - 1]
            high = _HIST_EDGES[index] if index < HIST_BUCKETS - 1 else low * HIST_FACTOR
            return low + (high - low) * ((target - seen) / count)
        seen += count
    return _HIST_EDGES[-1]


# ----------------------------------------------------------------------------------
# Keys
# ----------------------------------------------------------------------------------


def generate_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP384R1())


def private_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def public_pem(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> str:
    public = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    return public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def load_private_key(pem: bytes) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp384r1":
        raise ValueError("the client key must be an ECDSA key on the P-384 curve")
    return key


def load_public_key(pem: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp384r1":
        raise ValueError("the public key must be an ECDSA key on the P-384 curve")
    return key


def client_id(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> str:
    """The id a client is known by: SHA-256 over the DER form of its public key."""
    public = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def fingerprint(cid: str) -> str:
    """A shortened client id that is comfortable to read aloud: ab12:cd34:ef56:7890."""
    return ":".join(cid[i : i + 4] for i in range(0, 16, 4))


def load_or_create_key(path: str) -> tuple[ec.EllipticCurvePrivateKey, bool]:
    """Returns the client's private key, generating and saving one on first use."""
    if os.path.isfile(path):
        with open(path, "rb") as handle:
            return load_private_key(handle.read()), False
    key = generate_key()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    # Created with mode 0600 from the start, so the key is never readable by others.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(private_pem(key))
    return key, True


# ----------------------------------------------------------------------------------
# Signing
# ----------------------------------------------------------------------------------


def _signed_bytes(path: str, seq: int, body: bytes) -> bytes:
    digest = hashlib.sha384(body).hexdigest()
    return f"churn-v{PROTOCOL}\n{path}\n{seq}\n{digest}".encode("ascii")


def sign(key: ec.EllipticCurvePrivateKey, path: str, seq: int, body: bytes) -> str:
    signature = key.sign(_signed_bytes(path, seq, body), ec.ECDSA(hashes.SHA384()))
    return base64.b64encode(signature).decode("ascii")


def verify(key: ec.EllipticCurvePublicKey, path: str, seq: int, body: bytes, signature: str) -> bool:
    try:
        raw = base64.b64decode(signature, validate=True)
        key.verify(raw, _signed_bytes(path, seq, body), ec.ECDSA(hashes.SHA384()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ----------------------------------------------------------------------------------
# Bodies
# ----------------------------------------------------------------------------------


def pack(payload: dict) -> bytes:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return gzip.compress(raw, compresslevel=5)


def unpack(body: bytes, max_bytes: int) -> dict:
    """Decompresses and parses a body, refusing one that would expand past max_bytes."""
    decompressor = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)
    raw = decompressor.decompress(body, max_bytes + 1)
    if len(raw) > max_bytes or decompressor.unconsumed_tail:
        raise ValueError("packet is too large once unpacked")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("packet is not a JSON object")
    return payload
