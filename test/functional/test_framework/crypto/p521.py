#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only implementation of ECDSA over NIST P-521 (secp521r1) with SHA-512

Public keys are 67-byte compressed points and signatures the 132-byte r || s, see
doc/p2mr-pqc.md. Signing uses the deterministic nonces of RFC 6979.

WARNING: This code is slow, does not properly protect keys, and is trivially
vulnerable to side channel attacks. Do not use for anything but tests."""
import hashlib
import hmac
import unittest

# Curve parameters, from SEC 2 section 2.6.1.
P = 2**521 - 1
B = 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00
GX = 0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66
GY = 0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650
ORDER = 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409

# Size in bytes of a field element, coordinate or scalar.
ELEMENT_SIZE = 66
# A compressed public key: 0x02 or 0x03, then the X coordinate.
PUBKEY_SIZE = 1 + ELEMENT_SIZE
SIGNATURE_SIZE = 2 * ELEMENT_SIZE

# The point at infinity.
INFINITY = None
G = (GX, GY)


def point_add(a, b):
    """Add two points in affine coordinates."""
    if a is INFINITY:
        return b
    if b is INFINITY:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return INFINITY
        lam = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def point_mul(k, a):
    """Multiply a point by a scalar."""
    r = INFINITY
    for i in reversed(range(k.bit_length())):
        r = point_add(r, r)
        if (k >> i) & 1:
            r = point_add(r, a)
    return r


def lift_x(x, odd=False):
    """The point with X coordinate x and a Y coordinate of the given parity, or None."""
    if x >= P:
        return None
    c = (x**3 - 3 * x + B) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    if y % 2 != odd:
        if y == 0:
            return None
        y = P - y
    return (x, y)


def encode_point(point):
    """The compressed encoding of a point (67 bytes)."""
    return bytes([2 + point[1] % 2]) + point[0].to_bytes(ELEMENT_SIZE, 'big')


def decode_pubkey(pubkey):
    """The point of a compressed public key, or None."""
    if len(pubkey) != PUBKEY_SIZE or pubkey[0] not in (2, 3):
        return None
    return lift_x(int.from_bytes(pubkey[1:], 'big'), pubkey[0] == 3)


def compute_pubkey(seckey):
    """The compressed public key (67 bytes) of a secret key (66 bytes)."""
    assert len(seckey) == ELEMENT_SIZE
    d = int.from_bytes(seckey, 'big')
    assert 0 < d < ORDER
    return encode_point(point_mul(d, G))


def generate_key(seed):
    """Derive a (secret key, compressed public key) pair from a seed, deterministically."""
    wide = hashlib.sha512(b'\x00' + seed).digest() + hashlib.sha512(b'\x01' + seed).digest()
    d = int.from_bytes(wide, 'big') % (ORDER - 1) + 1
    seckey = d.to_bytes(ELEMENT_SIZE, 'big')
    return (seckey, compute_pubkey(seckey))


def digest(msg):
    """z: the SHA-512 digest of msg as a number. It has fewer bits than ORDER, so it is used whole."""
    return int.from_bytes(hashlib.sha512(msg).digest(), 'big')


def is_low_s(sig):
    """Whether a 132-byte signature has s <= ORDER // 2."""
    return len(sig) == SIGNATURE_SIZE and int.from_bytes(sig[ELEMENT_SIZE:], 'big') <= ORDER // 2


def verify_ecdsa(pubkey, sig, msg):
    """Verify an ECDSA-P521-SHA512 signature (132 bytes, r || s) under a compressed
    public key (67 bytes). A high s is valid."""
    if len(sig) != SIGNATURE_SIZE:
        return False
    point = decode_pubkey(pubkey)
    if point is None:
        return False
    r = int.from_bytes(sig[:ELEMENT_SIZE], 'big')
    s = int.from_bytes(sig[ELEMENT_SIZE:], 'big')
    if not (0 < r < ORDER and 0 < s < ORDER):
        return False
    w = pow(s, -1, ORDER)
    R = point_add(point_mul(digest(msg) * w % ORDER, G), point_mul(r * w % ORDER, point))
    return R is not INFINITY and R[0] % ORDER == r


def rfc6979_nonce(d, msg, extra=b''):
    """The deterministic nonce of RFC 6979 section 3.2, with HMAC-SHA512, for the
    secret d and the message msg. extra is the optional additional data of section
    3.6, to derive other nonces."""
    qlen = ORDER.bit_length()
    rlen = (qlen + 7) // 8

    def bits2int(b):
        v = int.from_bytes(b, 'big')
        return v >> (len(b) * 8 - qlen) if len(b) * 8 > qlen else v

    h1 = (bits2int(hashlib.sha512(msg).digest()) % ORDER).to_bytes(rlen, 'big')
    x = d.to_bytes(rlen, 'big')
    V = b'\x01' * 64
    K = b'\x00' * 64
    K = hmac.new(K, V + b'\x00' + x + h1 + extra, 'sha512').digest()
    V = hmac.new(K, V, 'sha512').digest()
    K = hmac.new(K, V + b'\x01' + x + h1 + extra, 'sha512').digest()
    V = hmac.new(K, V, 'sha512').digest()
    while True:
        T = b''
        while len(T) < rlen:
            V = hmac.new(K, V, 'sha512').digest()
            T += V
        k = bits2int(T[:rlen])
        if 0 < k < ORDER:
            return k
        K = hmac.new(K, V + b'\x00', 'sha512').digest()
        V = hmac.new(K, V, 'sha512').digest()


def sign_ecdsa(seckey, msg, extra=b'', low_s=True):
    """Sign msg with a secret key (66 bytes): the 132-byte r || s.

    The nonce is the one of RFC 6979 with SHA-512. extra derives another nonce, and
    so another valid signature. With low_s, s is at most ORDER // 2, as policy
    requires; without it, s is whatever the nonce gives."""
    assert len(seckey) == ELEMENT_SIZE
    d = int.from_bytes(seckey, 'big')
    assert 0 < d < ORDER
    z = digest(msg)
    while True:
        k = rfc6979_nonce(d, msg, extra)
        r = point_mul(k, G)[0] % ORDER
        s = pow(k, -1, ORDER) * (z + r * d) % ORDER
        if r != 0 and s != 0:
            break
        extra += b'\x00'
    if low_s and s > ORDER // 2:
        s = ORDER - s
    return r.to_bytes(ELEMENT_SIZE, 'big') + s.to_bytes(ELEMENT_SIZE, 'big')


def high_s(sig):
    """The other valid signature of a signature: (r, ORDER - s)."""
    s = int.from_bytes(sig[ELEMENT_SIZE:], 'big')
    return sig[:ELEMENT_SIZE] + (ORDER - s).to_bytes(ELEMENT_SIZE, 'big')


class TestFrameworkP521(unittest.TestCase):
    def test_curve(self):
        self.assertEqual((GY * GY - GX**3 + 3 * GX - B) % P, 0)
        self.assertIs(point_mul(ORDER, G), INFINITY)
        self.assertEqual(point_mul(ORDER - 1, G), (GX, P - GY))

    def test_rfc6979(self):
        # RFC 6979 appendix A.2.7: P-521, SHA-512, message "sample".
        d = 0x0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538
        k = 0x01DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F10198B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBFFD3
        self.assertEqual(rfc6979_nonce(d, b'sample'), k)
        sig = sign_ecdsa(d.to_bytes(ELEMENT_SIZE, 'big'), b'sample', low_s=False)
        self.assertEqual(int.from_bytes(sig[:ELEMENT_SIZE], 'big'), 0x0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA)
        self.assertEqual(int.from_bytes(sig[ELEMENT_SIZE:], 'big'), 0x0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A)

    def test_sign_verify(self):
        for i in range(4):
            seckey, pubkey = generate_key(bytes([i]))
            msg = hashlib.sha256(bytes([i])).digest()
            sig = sign_ecdsa(seckey, msg)
            self.assertTrue(is_low_s(sig))
            self.assertTrue(verify_ecdsa(pubkey, sig, msg))
            self.assertTrue(verify_ecdsa(pubkey, high_s(sig), msg))
            self.assertFalse(is_low_s(high_s(sig)))
            self.assertFalse(verify_ecdsa(pubkey, sig, msg + b'\x00'))
            self.assertFalse(verify_ecdsa(bytes([pubkey[0] ^ 1]) + pubkey[1:], sig, msg))
            for pos in (0, 65, 66, 131):
                bad = bytearray(sig)
                bad[pos] ^= 1
                self.assertFalse(verify_ecdsa(pubkey, bytes(bad), msg))
