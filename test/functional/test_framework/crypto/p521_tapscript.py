# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only packed66 signer adapted from rbitcoin-org/bitcoin 823292296d (bip-p521-schnorr).

Share curve arithmetic with the x-only P2MR test signer. Point encoding and
libp521/v4 hashing are specific to the tapscript scheme.
"""

import hashlib

from test_framework.crypto.p521 import ELEMENT_SIZE, G, ORDER, point_mul


def packed_point(scalar):
    x, y = point_mul(scalar, G)
    encoded = bytearray(x.to_bytes(ELEMENT_SIZE, "big"))
    encoded[0] |= (y & 1) << 7
    return bytes(encoded)


def frame(data: bytes) -> bytes:
    return len(data).to_bytes(8, "big") + data


def expand(tag: str, size: int, *parts: bytes) -> bytes:
    """libp521/v4 SHAKE256 expansion of the framed parts under a tag, to size bytes."""
    t = frame(b"libp521/v4") + frame(b"SHAKE256") + frame(tag.encode()) + size.to_bytes(8, "big")
    for part in parts:
        t += frame(part)
    return hashlib.shake_256(t).digest(size)


def hash_to_scalar(tag: str, *parts: bytes) -> int:
    return int.from_bytes(expand(tag, ELEMENT_SIZE, *parts), "big") % ORDER


def pubkey_gen(seckey: bytes) -> bytes:
    scalar = int.from_bytes(seckey, "big")
    assert len(seckey) == ELEMENT_SIZE and 0 < scalar < ORDER
    return packed_point(scalar)


def sign(msg: bytes, seckey: bytes) -> bytes:
    """Sign with zero auxiliary randomness, for functional tests only."""
    pk = pubkey_gen(seckey)
    mask = expand("schnorr/aux", ELEMENT_SIZE, bytes(32))
    masked = bytes(a ^ b for a, b in zip(seckey, mask))
    k = hash_to_scalar("schnorr/nonce", masked, pk, msg)
    assert k != 0
    r = packed_point(k)
    e = hash_to_scalar("schnorr/challenge", r, pk, msg)
    s = (k + e * int.from_bytes(seckey, "big")) % ORDER
    return r + s.to_bytes(ELEMENT_SIZE, "big")
