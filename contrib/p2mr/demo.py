#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Receive to a Pay-to-Merkle-Root output and spend it through each kind of leaf.

This drives a node of a network where P2MR is active (see doc/p2mr-pqc.md), with
a loaded wallet that has coins, through bitcoin-cli:

    contrib/p2mr/demo.py --cli="build/bin/bitcoin-cli -datadir=<dir>" [--mine-cmd=<command>]

It pays five P2MR outputs of one script tree from the wallet, then spends them
with a SHRINCS signature, a hybrid SHRINCS + P-521 signature, a hybrid
SHRINCS + P-521 + secp256k1 signature, a P-521 signature and a hybrid
P-521 + secp256k1 signature, back to the wallet. Between the steps it waits for a block, or runs
--mine-cmd to make one.

SHRINCS signatures are stateful: a key must never sign two messages at the same
state. The signers here keep their state in memory only, so each run makes new
SHRINCS keys from random seeds, and so a new P2MR address. The P-521 and secp256k1
keys are stateless and come from fixed strings.

WARNING: the signers are the test-only ones of the functional test framework. Do
not use this on a network of value.
"""
import argparse
import json
import os
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "test", "functional"))

from test_framework.crypto import p521  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.p2mr import (  # noqa: E402
    ECC_KEY_VERSION_HYBRID_SECP256K1,
    KEY_TYPE_HYBRID,
    KEY_TYPE_HYBRID_SECP256K1,
    KEY_TYPE_SHRINCS,
    LEAF_VERSION_ECC,
    LEAF_VERSION_PQC,
    ShrincsKey,
    ecc_hybrid_secp256k1_pubkey,
    generate_secp256k1_key,
    p2mr_construct,
    p2mr_control_block,
    p2mr_sighash,
    pqc_hybrid_pubkey,
    pqc_hybrid_secp256k1_pubkey,
    pqc_shrincs_pubkey,
    sign_ecc,
    sign_ecc_hybrid_secp256k1,
    sign_pqc_hybrid,
    sign_pqc_hybrid_secp256k1,
    sign_pqc_shrincs,
)
from test_framework.script import CScript, OP_CHECKSIG, SIGHASH_ALL  # noqa: E402

AMOUNT = 100_000
FEE = 10_000


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cli", required=True, help="the bitcoin-cli command, with its options")
    parser.add_argument("--mine-cmd", help="a command that makes a block; without it, wait for one")
    parser.add_argument("--timeout", type=int, default=3600, help="seconds to wait for the transactions of a step to confirm (default: 3600)")
    args = parser.parse_args()

    def cli(*params):
        out = subprocess.run(shlex.split(args.cli) + [str(p) for p in params], capture_output=True, text=True)
        if out.returncode != 0:
            sys.exit(f"bitcoin-cli {params[0]} failed: {out.stderr.strip()}")
        try:
            return json.loads(out.stdout)
        except json.JSONDecodeError:
            return out.stdout.strip()

    def confirm(txids):
        """Wait until every transaction is in a block, running --mine-cmd for each new block."""
        deadline = time.time() + args.timeout
        while not all(cli("gettransaction", txid)["confirmations"] >= 1 for txid in txids):
            if time.time() > deadline:
                sys.exit(f"Not all of {txids} confirmed within {args.timeout} seconds")
            height = cli("getblockcount")
            if args.mine_cmd:
                subprocess.run(args.mine_cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            while cli("getblockcount") == height and time.time() <= deadline:
                time.sleep(1)

    tripwire = cli("getp2mrtripwireinfo")
    if not tripwire["active"]:
        sys.exit("P2MR is not active on this network: see doc/p2mr-pqc.md")

    print("Generating keys")
    # A fixed seed would sign at the same state on every run.
    shrincs_key = ShrincsKey(os.urandom(32), depth=16)
    hybrid_shrincs_key = ShrincsKey(os.urandom(32), depth=16)
    hybrid_secp256k1_shrincs_key = ShrincsKey(os.urandom(32), depth=16)
    p521_seckey, p521_pubkey = p521.generate_key(b"demo p521")
    secp256k1_seckey, secp256k1_pubkey = generate_secp256k1_key(b"demo secp256k1")
    tree = p2mr_construct([
        ("shrincs", CScript([pqc_shrincs_pubkey(shrincs_key), OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("hybrid", CScript([pqc_hybrid_pubkey(hybrid_shrincs_key, p521_pubkey), OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("hybrid_secp256k1", CScript([pqc_hybrid_secp256k1_pubkey(hybrid_secp256k1_shrincs_key, p521_pubkey, secp256k1_pubkey), OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("p521", CScript([p521_pubkey, OP_CHECKSIG]), LEAF_VERSION_ECC),
        ("p521_secp256k1", CScript([ecc_hybrid_secp256k1_pubkey(p521_pubkey, secp256k1_pubkey), OP_CHECKSIG]), LEAF_VERSION_ECC),
    ])
    address = cli("decodescript", tree.scriptPubKey.hex())["address"]
    print(f"P2MR address: {address}")

    signers = {
        "shrincs": lambda sighash: sign_pqc_shrincs(shrincs_key, sighash(KEY_TYPE_SHRINCS), SIGHASH_ALL),
        "hybrid": lambda sighash: sign_pqc_hybrid(hybrid_shrincs_key, p521_seckey, sighash(KEY_TYPE_HYBRID), SIGHASH_ALL),
        "hybrid_secp256k1": lambda sighash: sign_pqc_hybrid_secp256k1(hybrid_secp256k1_shrincs_key, p521_seckey, secp256k1_seckey, sighash(KEY_TYPE_HYBRID_SECP256K1), SIGHASH_ALL),
        "p521": lambda sighash: sign_ecc(p521_seckey, sighash(0), SIGHASH_ALL),
        "p521_secp256k1": lambda sighash: sign_ecc_hybrid_secp256k1(p521_seckey, secp256k1_seckey, sighash(ECC_KEY_VERSION_HYBRID_SECP256K1), SIGHASH_ALL),
    }
    if tripwire["tripped"]:
        print(f"The Tripwire was tripped at height {tripwire['height']}: not spending through the ECC leaves")
        del signers["p521"]
        del signers["p521_secp256k1"]

    # One payment per leaf to spend through.
    outpoints = []
    funding_txids = []
    for _ in signers:
        txid = cli("sendtoaddress", address, f"{AMOUNT / 100_000_000:.8f}")
        funding = cli("decoderawtransaction", cli("gettransaction", txid)["hex"])
        n, = [vout["n"] for vout in funding["vout"] if vout["scriptPubKey"]["hex"] == tree.scriptPubKey.hex()]
        outpoints.append(COutPoint(int(txid, 16), n))
        funding_txids.append(txid)
        print(f"Paid {AMOUNT} sat to it in {txid}")
    print("Waiting for the payments to confirm")
    confirm(funding_txids)

    spent = CTxOut(AMOUNT, tree.scriptPubKey)
    back = bytes.fromhex(cli("getaddressinfo", cli("getnewaddress"))["scriptPubKey"])
    txids = []
    for (name, signer), outpoint in zip(signers.items(), outpoints):
        leaf = tree.leaves[name]
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint, nSequence=0xfffffffd)]
        tx.vout = [CTxOut(AMOUNT - FEE, back)]
        sig = signer(lambda key_version: p2mr_sighash(tx, [spent], SIGHASH_ALL, 0, leaf, key_version=key_version))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, bytes(leaf.script), p2mr_control_block(leaf)]
        txid = cli("sendrawtransaction", tx.serialize().hex())
        txids.append(txid)
        print(f"Spent through the {name} leaf in {txid}: a {len(sig)}-byte signature, {tx.get_vsize()} vbytes")
    print("Waiting for the spends to confirm")
    confirm(txids)
    print(f"All {len(txids)} spends are in a block")


if __name__ == "__main__":
    main()
