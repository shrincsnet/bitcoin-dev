#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Waystone outputs and Wayscript keys, signatures and signature messages (BitcoinWaystone/bips).

The outputs are in witness v3 instead of v2. Written from the text of the BIPs, apart from the
node's implementation. WARNING: slow and variable-time, for tests only.
"""

import hashlib

from test_framework.crypto import shrincs
from test_framework.key import TaggedHash, compute_xonly_pubkey, sign_schnorr
from test_framework.messages import ser_compact_size, ser_string
from test_framework.p521 import B, G, N, P, point_add, point_mul
from test_framework.script import (
    ANNEX_TAG,
    BIP341_sha_amounts,
    BIP341_sha_outputs,
    BIP341_sha_prevouts,
    BIP341_sha_scriptpubkeys,
    BIP341_sha_sequences,
    CScript,
    OP_3,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_SINGLE,
)

LEAF_VERSION_WAYSCRIPT = 0xc2

SECP256K1 = 0x01
SECP521R1 = 0x02
SHRINCS = 0x40
SHRINCS_CONTEXT = b"bitcoin0"


def sha256(data):
    return hashlib.sha256(data).digest()


# BIP-Schnorr-secp521r1

def xsha256(tag, msg, size):
    prefix = len(msg).to_bytes(4, "big") + msg
    out = b"".join(TaggedHash(tag, prefix + i.to_bytes(4, "big")) for i in range((size + 31) // 32))
    return out[:size]


def p521_encode_point(point):
    x, y = point
    return bytes([8 | (y & 1) << 1 | x >> 520]) + (x % 2**520).to_bytes(65, "big")


def p521_decode_point(data):
    if len(data) != 66 or data[0] & 0xfc != 8:
        return None
    x = (data[0] & 1) << 520 | int.from_bytes(data[1:], "big")
    if x >= P:
        return None
    c = (x**3 - 3 * x + B) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return (x, y if y & 1 == (data[0] >> 1) & 1 else P - y)


def p521_challenge(r, pubkey, msg):
    return int.from_bytes(TaggedHash("secp521r1-schnorr/challenge", r + pubkey + msg), "big")


def p521_sign(d, msg, aux=bytes(32)):
    """d: the secret key as an integer."""
    pubkey = p521_encode_point(point_mul(G, d))
    mask = xsha256("secp521r1-schnorr/aux", aux + pubkey, 66)
    masked = bytes(a ^ b for a, b in zip(d.to_bytes(66, "big"), mask))
    k = int.from_bytes(xsha256("secp521r1-schnorr/nonce", masked + pubkey + msg, 66), "big") % 2**521
    assert 0 < k < N
    r = p521_encode_point(point_mul(G, k))
    s = (k + p521_challenge(r, pubkey, msg) * d) % N
    return bytes([r[0] | 0x10 | (s >> 520) << 2]) + r[1:] + (s % 2**520).to_bytes(65, "big")


def p521_verify(pubkey, msg, sig):
    if len(sig) != 131 or sig[0] & 0xf8 != 0x18:
        return False
    r_bytes = bytes([sig[0] & 0x0b]) + sig[1:66]
    p, r = p521_decode_point(pubkey), p521_decode_point(r_bytes)
    s = (sig[0] >> 2 & 1) << 520 | int.from_bytes(sig[66:], "big")
    if p is None or r is None or s >= N:
        return False
    return point_mul(G, s) == point_add(r, point_mul(p, p521_challenge(r_bytes, pubkey, msg)))


# BIP-Waystone

class Leaf:
    def __init__(self, version, script, path):
        self.version = version
        self.script = bytes(script)
        self.path = path

    @property
    def hash(self):
        return TaggedHash("TapLeaf", bytes([self.version]) + ser_string(self.script))

    @property
    def control(self):
        return bytes([self.version]) + self.path

    @property
    def path_hash(self):
        return TaggedHash("TapLeafPath", self.hash + self.path)


def waystone_tree(tree):
    """tree: a leaf (script) or (version, script), or a list of two trees. Returns the leaves, left to right, and the root."""
    if not isinstance(tree, list):
        version, script = tree if isinstance(tree, tuple) else (LEAF_VERSION_WAYSCRIPT, tree)
        leaf = Leaf(version, script, b"")
        return [leaf], leaf.hash
    (left, left_hash), (right, right_hash) = map(waystone_tree, tree)
    for leaf in left:
        leaf.path += right_hash
    for leaf in right:
        leaf.path += left_hash
    return left + right, TaggedHash("TapBranch", b"".join(sorted([left_hash, right_hash])))


def waystone_script(root):
    return CScript([OP_3, root])


def is_waystone(script_pubkey):
    return len(script_pubkey) == 34 and bytes(script_pubkey[:2]) == b"\x53\x20"


# BIP-Wayscript

def input_annex(tx, spent, index):
    if not is_waystone(spent[index].scriptPubKey) or index >= len(tx.wit.vtxinwit):
        return None
    stack = tx.wit.vtxinwit[index].scriptWitness.stack
    return stack[-1] if len(stack) >= 2 and stack[-1][:1] == bytes([ANNEX_TAG]) else None


def wayscript_msg(tx, spent, index, hash_type, leaf, pubkey, codesep=0xffffffff):
    """The signature message. The annexes are those in the witnesses of tx."""
    annex = input_annex(tx, spent, index)
    acp = hash_type & SIGHASH_ANYONECANPAY
    ss = bytes([1, hash_type])
    ss += tx.version.to_bytes(4, "little") + tx.nLockTime.to_bytes(4, "little")
    if not acp:
        ss += BIP341_sha_prevouts(tx) + BIP341_sha_amounts(spent) + BIP341_sha_scriptpubkeys(spent) + BIP341_sha_sequences(tx)
        ss += sha256(b"".join(ser_string(input_annex(tx, spent, i) or b"") for i in range(len(tx.vin))))
    if hash_type & 3 == SIGHASH_ALL:
        ss += BIP341_sha_outputs(tx)
    ss += bytes([2 + (annex is not None)])
    if acp:
        ss += tx.vin[index].prevout.serialize() + spent[index].serialize() + tx.vin[index].nSequence.to_bytes(4, "little")
        if annex is not None:
            ss += sha256(ser_compact_size(len(annex)) + annex)
    else:
        ss += index.to_bytes(4, "little")
    if hash_type & 3 == SIGHASH_SINGLE:
        ss += sha256(tx.vout[index].serialize()) if index < len(tx.vout) else bytes(32)
    ss += leaf.path_hash + pubkey + codesep.to_bytes(4, "little")
    return TaggedHash("TapSighash", ss)


class WayscriptKey:
    """A key of any defined type, with the SHRINCS signing state."""

    def __init__(self, key_type, seed):
        self.key_type = key_type
        self.secp256k1 = sha256(b"secp256k1" + seed)
        self.secp521r1 = int.from_bytes(hashlib.sha512(b"secp521r1" + seed).digest(), "big")
        self.shrincs, shrincs_pub = shrincs.shrincs_keygen(hashlib.sha384(seed).digest(), bytes([0, 24]))
        self.counter = 0
        self.components = {
            SECP256K1: compute_xonly_pubkey(self.secp256k1)[0],
            SECP521R1: p521_encode_point(point_mul(G, self.secp521r1)),
            SHRINCS: shrincs_pub,
        }
        self.pubkey = bytes([key_type]) + b"".join(pub for bit, pub in self.components.items() if key_type & bit)

    def sign_components(self, msg, *, stateless=False, ctx=SHRINCS_CONTEXT):
        """The component signatures of msg, in order, each on a hash of the message and signature before it."""
        sigs = []
        for bit in (SECP256K1, SECP521R1, SHRINCS):
            if not self.key_type & bit:
                continue
            if sigs:
                msg = TaggedHash("TapCombine", msg + sigs[-1])
            if bit == SECP256K1:
                sigs.append(sign_schnorr(self.secp256k1, msg))
            elif bit == SECP521R1:
                sigs.append(p521_sign(self.secp521r1, msg))
            else:
                counter = None if stateless else self.counter
                self.counter += not stateless
                sigs.append(shrincs.shrincs_sign(msg, ctx, self.shrincs, counter, None))
                assert isinstance(sigs[-1], bytes)
        return sigs

    def sign(self, msg, hash_type=SIGHASH_ALL, **kwargs):
        return b"".join(self.sign_components(msg, **kwargs)) + bytes([hash_type])
