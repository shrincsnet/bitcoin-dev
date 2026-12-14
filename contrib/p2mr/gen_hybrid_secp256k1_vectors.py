#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Write test vectors of the P2MR key types with a secp256k1 part, for other implementations.

The key types (see doc/p2mr-pqc.md):
- PQC leaf version 0xc2, type 0x07: SHRINCS + P-521 + secp256k1 (147-byte key);
- ECC leaf version 0xc4, 98-byte key: P-521 + secp256k1, with key_version 0x06.

Everything is deterministic: running this again writes the same file.

    contrib/p2mr/gen_hybrid_secp256k1_vectors.py > src/test/data/p2mr_hybrid_secp256k1_vectors.json

The p2mr_tests unit test checks every vector against the consensus code: the
result of the spend, the signature message and each part of the signature.

WARNING: the keys come from fixed strings and the signers are the test-only ones
of the functional test framework.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "test", "functional"))

from test_framework.crypto import p521  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.p2mr import (  # noqa: E402
    ECC_KEY_VERSION_HYBRID_SECP256K1,
    KEY_TYPE_HYBRID_SECP256K1,
    LEAF_VERSION_ECC,
    LEAF_VERSION_PQC,
    ShrincsKey,
    ecc_hybrid_secp256k1_pubkey,
    generate_secp256k1_key,
    p2mr_construct,
    p2mr_control_block,
    p2mr_sighash,
    pqc_hybrid_secp256k1_pubkey,
    sign_secp256k1,
)
from test_framework.script import (  # noqa: E402
    CScript,
    OP_CHECKSIG,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_DEFAULT,
    SIGHASH_SINGLE,
)

AMOUNT = 100_000
FEE = 1_000

ERR_SECP256K1 = "Invalid secp256k1 Schnorr signature of a P2MR hybrid key"
ERR_P521 = "Invalid P-521 Schnorr signature"
ERR_SHRINCS = "Invalid SHRINCS signature"


def main():
    shrincs_seed = b"p2mr hybrid secp256k1 vectors: shrincs"
    shrincs_key = ShrincsKey(shrincs_seed, depth=8)
    p521_seckey, p521_pubkey = p521.generate_key(b"p2mr hybrid secp256k1 vectors: p521")
    secp_seckey, secp_pubkey = generate_secp256k1_key(b"p2mr hybrid secp256k1 vectors: secp256k1")

    pqc_key = pqc_hybrid_secp256k1_pubkey(shrincs_key, p521_pubkey, secp_pubkey)
    ecc_key = ecc_hybrid_secp256k1_pubkey(p521_pubkey, secp_pubkey)
    # Two leaves: a tree of a single leaf is anyone-can-spend.
    tree = p2mr_construct([
        ("pqc", CScript([pqc_key, OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("ecc", CScript([ecc_key, OP_CHECKSIG]), LEAF_VERSION_ECC),
    ])
    spent = CTxOut(AMOUNT, tree.scriptPubKey)
    # A P2WPKH output of a fixed key hash.
    destination = bytes([0x00, 0x14]) + hashlib.sha256(b"p2mr hybrid secp256k1 vectors: destination").digest()[:20]

    def unsigned_tx(index):
        tx = CTransaction()
        tx.version = 2
        prev_txid = int.from_bytes(hashlib.sha256(b"p2mr hybrid secp256k1 vectors: prevout").digest(), "little")
        tx.vin = [CTxIn(COutPoint(prev_txid, index), nSequence=0xfffffffd)]
        tx.vout = [CTxOut(AMOUNT - FEE, destination)]
        tx.nLockTime = 0
        return tx

    vectors = []

    def add(comment, leaf_name, hash_type, make_parts, error=None, *, tree=tree, spent=spent, pqc_key=pqc_key, bad_secp_pubkey=None):
        """make_parts(sighash) returns the parts of the signature, and their messages.

        bad_secp_pubkey is the secp256k1 part of the key if it is not the one of "keys"."""
        leaf = tree.leaves[leaf_name]
        pqc = leaf_name == "pqc"
        key_version = KEY_TYPE_HYBRID_SECP256K1 if pqc else ECC_KEY_VERSION_HYBRID_SECP256K1
        tx = unsigned_tx(len(vectors))
        unsigned_hex = tx.serialize().hex()
        sighash = p2mr_sighash(tx, [spent], hash_type, 0, leaf, key_version=key_version)
        parts = make_parts(sighash)
        sig = parts["secp256k1_sig"] + parts["p521_sig"] + parts.get("shrincs_sig", b"")
        if hash_type != SIGHASH_DEFAULT:
            sig += bytes([hash_type])
        stack = [sig, bytes(leaf.script), p2mr_control_block(leaf)]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        vector = {
            "comment": comment,
            "leaf_version": leaf.version,
            "pubkey": (pqc_key if pqc else ecc_key).hex(),
            "leaf_script": bytes(leaf.script).hex(),
            "leaf_hash": leaf.leaf_hash.hex(),
            "control_block": p2mr_control_block(leaf).hex(),
            "merkle_root": tree.merkle_root.hex(),
            "script_pubkey": tree.scriptPubKey.hex(),
            "prevouts": [spent.serialize().hex()],
            "input_index": 0,
            "unsigned_tx": unsigned_hex,
            "hash_type": hash_type,
            "key_version": key_version,
            "sighash": sighash.hex(),
            "secp256k1_msg": parts["secp256k1_msg"].hex(),
            "secp256k1_sig": parts["secp256k1_sig"].hex(),
            "p521_msg": parts["p521_msg"].hex(),
            "p521_sig": parts["p521_sig"].hex(),
        }
        if bad_secp_pubkey is not None:
            vector["secp256k1_pubkey"] = bad_secp_pubkey.hex()
        if pqc:
            vector["shrincs_msg"] = parts["shrincs_msg"].hex()
            vector["shrincs_sig"] = parts["shrincs_sig"].hex()
            vector["shrincs_state_ctr"] = parts["shrincs_state_ctr"]
        vector.update({
            "signature": sig.hex(),
            "witness": [item.hex() for item in stack],
            "tx": tx.serialize().hex(),
            "error": error,
        })
        vectors.append(vector)

    def chained(sighash, *, secp_msg=None, p521_msg=None, shrincs_msg=None, pqc=True):
        """The parts of a signature by the chained rule, unless a message is given."""
        parts = {}
        parts["secp256k1_msg"] = sighash if secp_msg is None else secp_msg
        parts["secp256k1_sig"] = sign_secp256k1(secp_seckey, parts["secp256k1_msg"])
        parts["p521_msg"] = sighash + parts["secp256k1_sig"] if p521_msg is None else p521_msg(parts)
        parts["p521_sig"] = p521.sign_schnorr(p521_seckey, parts["p521_msg"])
        if pqc:
            parts["shrincs_msg"] = sighash + parts["secp256k1_sig"] + parts["p521_sig"] if shrincs_msg is None else shrincs_msg(parts)
            parts["shrincs_state_ctr"] = shrincs_key.counter
            parts["shrincs_sig"] = shrincs_key.sign(parts["shrincs_msg"])
        return parts

    add("PQC 0x07, SIGHASH_ALL", "pqc", SIGHASH_ALL, lambda m: chained(m))
    add("PQC 0x07, SIGHASH_SINGLE|ANYONECANPAY", "pqc", SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, lambda m: chained(m))
    add("ECC 98-byte key, SIGHASH_DEFAULT (196-byte signature)", "ecc", SIGHASH_DEFAULT, lambda m: chained(m, pqc=False))
    add("ECC 98-byte key, SIGHASH_ALL (197-byte signature)", "ecc", SIGHASH_ALL, lambda m: chained(m, pqc=False))
    add("invalid: PQC 0x07, P-521 signs the bare sighash", "pqc", SIGHASH_ALL,
        lambda m: chained(m, p521_msg=lambda p: m), ERR_P521)
    add("invalid: PQC 0x07, SHRINCS does not sign the secp256k1 signature", "pqc", SIGHASH_ALL,
        lambda m: chained(m, shrincs_msg=lambda p: m + p["p521_sig"]), ERR_SHRINCS)
    add("invalid: ECC 98-byte key, P-521 signs the bare sighash", "ecc", SIGHASH_DEFAULT,
        lambda m: chained(m, p521_msg=lambda p: m, pqc=False), ERR_P521)
    # The sighash of key_version 0, the one of a 66-byte key, in place of 0x06.
    tx0 = unsigned_tx(len(vectors))
    sighash0 = p2mr_sighash(tx0, [spent], SIGHASH_DEFAULT, 0, tree.leaves["ecc"], key_version=0)
    add("invalid: ECC 98-byte key, signed with key_version 0", "ecc", SIGHASH_DEFAULT,
        lambda m: chained(sighash0, pqc=False), ERR_SECP256K1)

    # A 32-byte secp256k1 part that is not an x-only point (it is larger than the field size): the
    # signature parts are those of the valid key, so only the key is wrong.
    bad_secp_pubkey = bytes([0xff] * 32)
    bad_pqc_key = pqc_hybrid_secp256k1_pubkey(shrincs_key, p521_pubkey, bad_secp_pubkey)
    bad_tree = p2mr_construct([
        ("pqc", CScript([bad_pqc_key, OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("ecc", CScript([ecc_key, OP_CHECKSIG]), LEAF_VERSION_ECC),
    ])
    add("invalid: PQC 0x07, the secp256k1 key is not an x-only point", "pqc", SIGHASH_ALL,
        lambda m: chained(m), ERR_SECP256K1, tree=bad_tree, spent=CTxOut(AMOUNT, bad_tree.scriptPubKey),
        pqc_key=bad_pqc_key, bad_secp_pubkey=bad_secp_pubkey)

    out = {
        "comment": "P2MR secp256k1 hybrid key types, see doc/p2mr-pqc.md. Written by contrib/p2mr/gen_hybrid_secp256k1_vectors.py. "
                   "Byte strings are hex. prevouts are serialized CTxOuts (8-byte LE amount, scriptPubKey with its size). "
                   "Secret keys: p521 and secp256k1 are big-endian scalars; shrincs_seckey is the 82-byte serialized SHRINCS secret key "
                   "from shrincs_keygen(SHA384(shrincs_seed_preimage), shrincs_structure). Signatures use zero auxiliary randomness "
                   "and stateful SHRINCS signing at shrincs_state_ctr with an empty context. error is the script error of the spend, or null.",
        "keys": {
            "secp256k1_seckey": secp_seckey.hex(),
            "secp256k1_pubkey": secp_pubkey.hex(),
            "p521_seckey": p521_seckey.hex(),
            "p521_pubkey": p521_pubkey.hex(),
            "shrincs_seed_preimage": shrincs_seed.hex(),
            "shrincs_structure": shrincs_key.structure.hex(),
            "shrincs_seckey": shrincs_key.seckey.hex(),
            "shrincs_pubkey": shrincs_key.pubkey.hex(),
            "pqc_pubkey_0x07": pqc_key.hex(),
            "ecc_pubkey_98": ecc_key.hex(),
        },
        "vectors": vectors,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
