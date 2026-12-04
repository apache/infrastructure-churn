"""Counting unique visitors without keeping every address.

"How many different clients did this site see in the last week?" cannot be answered
by adding up per-minute counts, because the same address shows up in many minutes.
A sketch can be merged: the sketch for a week is the merge of the sketches for its
minutes, and the sketches of two machines merge into one for the pair.

Small sets are kept exactly (a handful of hashes). Past 48 members the sketch turns
into a HyperLogLog with 256 one-byte registers, which estimates the count to within
about 6% however large it gets, in 256 bytes.
"""

from __future__ import annotations

import base64
import hashlib
import math

REGISTERS = 256
SMALL_MAX = 48
_ALPHA = 0.7213 / (1 + 1.079 / REGISTERS)
_HASH_BITS = 56                      # bits left after 8 are used to pick a register

_hash_cache: dict[str, int] = {}


def ip_hash(ip: str) -> int:
    """A stable 64-bit hash of an address. The same on every machine and every run."""
    hit = _hash_cache.get(ip)
    if hit is None:
        if len(_hash_cache) > 200_000:
            _hash_cache.clear()
        hit = int.from_bytes(hashlib.blake2b(ip.encode("utf-8", "replace"), digest_size=8).digest(), "big")
        _hash_cache[ip] = hit
    return hit


class Sketch:
    __slots__ = ("small", "registers")

    def __init__(self):
        self.small: set[int] | None = set()
        # Empty for as long as `small` is in use; REGISTERS bytes once it is not.
        self.registers = bytearray()

    # -- building ------------------------------------------------------------------

    def _promote(self) -> None:
        self.registers = bytearray(REGISTERS)
        small, self.small = self.small, None
        for value in small or ():
            self._set(value)

    def _set(self, value: int) -> None:
        index = value & (REGISTERS - 1)
        rest = value >> 8
        rank = _HASH_BITS - rest.bit_length() + 1
        if rank > self.registers[index]:
            self.registers[index] = rank

    def update(self, hashes) -> None:
        if self.small is not None:
            self.small.update(hashes)
            if len(self.small) > SMALL_MAX:
                self._promote()
            return
        for value in hashes:
            self._set(value)

    def merge(self, other: "Sketch") -> None:
        if other.small is not None:
            self.update(other.small)
            return
        if self.small is not None:
            self._promote()
        mine, theirs = self.registers, other.registers
        for index in range(REGISTERS):
            if theirs[index] > mine[index]:
                mine[index] = theirs[index]

    # -- reading -------------------------------------------------------------------

    def count(self) -> int:
        if self.small is not None:
            return len(self.small)
        total = 0.0
        zeros = 0
        for value in self.registers:
            total += 2.0 ** -value
            if value == 0:
                zeros += 1
        estimate = _ALPHA * REGISTERS * REGISTERS / total
        if estimate <= 2.5 * REGISTERS and zeros:
            estimate = REGISTERS * math.log(REGISTERS / zeros)   # small-range correction
        return int(round(estimate))

    # -- storing -------------------------------------------------------------------

    def dump(self):
        """A JSON-friendly form: a list of hashes while small, base64 text after that."""
        if self.small is not None:
            return sorted(self.small)
        return base64.b64encode(bytes(self.registers)).decode("ascii")

    @classmethod
    def load(cls, stored) -> "Sketch":
        sketch = cls()
        if isinstance(stored, list):
            sketch.small = {int(v) for v in stored}
            if len(sketch.small) > SMALL_MAX:
                sketch._promote()
        elif isinstance(stored, str) and stored:
            raw = base64.b64decode(stored)
            if len(raw) == REGISTERS:
                sketch.small = None
                sketch.registers = bytearray(raw)
        return sketch
