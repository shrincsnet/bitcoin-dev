#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/test/data/p521_ecdsa_vectors.json.

The vectors are signed and judged by test_framework/crypto/p521.py, whose
signatures are checked to be those of OpenSSL with RFC 6979 nonces, and every
verdict is checked against OpenSSL through the python `cryptography` package, an
independent implementation, when it can parse the input. Usage:

    contrib/p2mr/gen_p521_ecdsa_vectors.py > src/test/data/p521_ecdsa_vectors.json
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../test/functional"))
from test_framework.crypto import p521  # noqa: E402
from test_framework.crypto.p521 import ELEMENT_SIZE, G, ORDER, P  # noqa: E402

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature  # noqa: E402


def openssl_verify(pubkey, sig, msg):
    """OpenSSL's verdict, or None if it cannot represent the input."""
    if len(sig) != p521.SIGNATURE_SIZE:
        return None
    r = int.from_bytes(sig[:ELEMENT_SIZE], 'big')
    s = int.from_bytes(sig[ELEMENT_SIZE:], 'big')
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP521R1(), pubkey)
    except ValueError:
        return None
    try:
        key.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA512()))
        return True
    except InvalidSignature:
        return False


def openssl_sign(seckey, msg):
    """OpenSSL's deterministic (RFC 6979) signature, with whatever s it gives."""
    key = ec.derive_private_key(int.from_bytes(seckey, 'big'), ec.SECP521R1())
    r, s = decode_dss_signature(key.sign(msg, ec.ECDSA(hashes.SHA512(), deterministic_signing=True)))
    return num(r) + num(s)


def num(x):
    return x.to_bytes(ELEMENT_SIZE, 'big')


vectors: list[dict] = []


def add(pubkey, msg, sig, comment):
    valid = p521.verify_ecdsa(pubkey, sig, msg)
    oracle = openssl_verify(pubkey, sig, msg)
    if oracle is not None:
        assert oracle == valid, comment
    vectors.append({"pubkey": pubkey.hex(), "msg": msg.hex(), "sig": sig.hex(), "valid": valid,
                    "low_s": p521.is_low_s(sig), "comment": comment})


def check_signer(seckey, msg):
    """The test framework's signer gives OpenSSL's signature, with the low s."""
    openssl_sig = openssl_sign(seckey, msg)
    assert p521.sign_ecdsa(seckey, msg, low_s=False) == openssl_sig
    return openssl_sig


def scalar_vectors(seckey_int, comment):
    seckey = num(seckey_int)
    pubkey = p521.compute_pubkey(seckey)
    for msg, what in ((hashlib.sha256(comment.encode()).digest(), "32-byte message"), (b"", "empty message"), (bytes(range(200)), "200-byte message")):
        check_signer(seckey, msg)
        sig = p521.sign_ecdsa(seckey, msg)
        add(pubkey, msg, sig, f"{comment}, {what}")
        add(pubkey, msg, p521.high_s(sig), f"{comment}, {what}, high s")


# Ordinary keys, both parities of Y.
odd_keys = even_keys = 0
for i in range(40):
    seckey, pubkey = p521.generate_key(b"p521 ecdsa vectors " + bytes([i]))
    if pubkey[0] == 3 and odd_keys < 6:
        odd_keys += 1
    elif pubkey[0] == 2 and even_keys < 6:
        even_keys += 1
    else:
        continue
    msg = hashlib.sha256(bytes([i])).digest()
    openssl_sig = check_signer(seckey, msg)
    add(pubkey, msg, openssl_sig, f"key {i}, signed by OpenSSL ({'low' if p521.is_low_s(openssl_sig) else 'high'} s)")
    sig = p521.sign_ecdsa(seckey, msg)
    add(pubkey, msg, sig, f"key {i} (Y {'odd' if pubkey[0] == 3 else 'even'}), 32-byte message")
    add(pubkey, msg, p521.high_s(sig), f"key {i} (Y {'odd' if pubkey[0] == 3 else 'even'}), 32-byte message, high s")
assert odd_keys == 6 and even_keys == 6

# Special secret keys: 1 (Q = G), 2, n - 1 (Q = -G, so that G + Q is the point at infinity), n - 2.
scalar_vectors(1, "secret key 1")
scalar_vectors(2, "secret key 2")
scalar_vectors(ORDER - 1, "secret key n-1")
scalar_vectors(ORDER - 2, "secret key n-2")

# Invalid signatures.
seckey, pubkey = p521.generate_key(b"p521 ecdsa vectors: invalid")
msg = hashlib.sha256(b"invalid").digest()
sig = p521.sign_ecdsa(seckey, msg)
r = int.from_bytes(sig[:ELEMENT_SIZE], 'big')
s = int.from_bytes(sig[ELEMENT_SIZE:], 'big')
add(pubkey, msg, sig, "valid")
add(pubkey, b"other", sig, "other message")
add(pubkey, msg + b"\x00", sig, "message extended")
for pos in (0, 1, 30, 65, 66, 67, 100, 131):
    bad = bytearray(sig)
    bad[pos] ^= 1 << (pos % 8)
    add(pubkey, msg, bytes(bad), f"signature byte {pos} changed")
add(bytes([pubkey[0] ^ 1]) + pubkey[1:], msg, sig, "public key with the other parity of Y")
add(p521.generate_key(b"other")[1], msg, sig, "other public key")
add(pubkey, msg, num(r) + num(s + ORDER)[-ELEMENT_SIZE:], "s + n, truncated to 66 bytes")
add(pubkey, msg, num(r) + num(ORDER), "s = n")
add(pubkey, msg, num(r) + num(0), "s = 0")
add(pubkey, msg, num(r + ORDER) + num(s), "r + n")
add(pubkey, msg, num(ORDER) + num(s), "r = n")
add(pubkey, msg, num(0) + num(s), "r = 0")
add(pubkey, msg, num(P) + num(s), "r = p")
add(pubkey, msg, bytes([0xff]) * ELEMENT_SIZE + num(s), "r = 2^528 - 1")
add(pubkey, msg, sig[:-1], "signature truncated")
add(pubkey, msg, sig + b"\x00", "signature extended")
add(pubkey, msg, b"", "empty signature")
add(pubkey, msg, bytes([0x30]) + sig, "DER-like prefix")
add(pubkey[:-1], msg, sig, "public key truncated")
add(pubkey + b"\x00", msg, sig, "public key extended")
add(pubkey[1:], msg, sig, "x-only public key")
add(bytes([4]) + pubkey[1:], msg, sig, "public key prefix 0x04")
add(bytes([0]) + pubkey[1:], msg, sig, "public key prefix 0x00")
add(bytes([2]) + num(P), msg, sig, "public key X = p")
add(pubkey[:1] + num(int.from_bytes(pubkey[1:], 'big') + 2**521), msg, sig, "public key X + 2^521")
off_curve = [x for x in range(3, 40) if p521.lift_x(x) is None][:3]
for x in off_curve:
    add(bytes([2]) + num(x), msg, sig, f"public key X = {x} is not on the curve")

# x(R) >= n: the check is x(R) mod n = r. Build a key for a chosen R, s and message:
# R = u1*G + u2*Q with u1 = z/s and u2 = r/s, so Q = (R - u1*G) / u2.
x = ORDER
while p521.lift_x(x) is None:
    x += 1
R = p521.lift_x(x)
msg = hashlib.sha256(b"x(R) >= n").digest()
z = p521.digest(msg)
r = x - ORDER
s = 0x1234567 * 2**400 + 0x89abcdef
w = pow(s, -1, ORDER)
u1, u2 = z * w % ORDER, r * w % ORDER
Q = p521.point_mul(pow(u2, -1, ORDER), p521.point_add(R, p521.point_mul(ORDER - u1, G)))
qkey = p521.encode_point(Q)
add(qkey, msg, num(r) + num(s), "x(R) >= n, r = x(R) - n")
add(qkey, msg, num(r) + num(ORDER - s), "x(R) >= n, r = x(R) - n, high s")
add(qkey, msg, num(x) + num(s), "x(R) >= n, r = x(R) unreduced")

# u1*G + u2*Q is the point at infinity: Q = -(z / r) * G.
msg = hashlib.sha256(b"infinity").digest()
z = p521.digest(msg)
r, s = 0x5555, 0x7777
Q = p521.point_mul((ORDER - z * pow(r, -1, ORDER)) % ORDER, G)
add(p521.encode_point(Q), msg, num(r) + num(s), "u1*G + u2*Q is the point at infinity")

assert sum(v["valid"] for v in vectors) >= 30
json.dump(vectors, sys.stdout, indent=1)
sys.stdout.write("\n")
