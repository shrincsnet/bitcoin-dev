#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test HashCover's P2MR rule: P2MR leaves of version 0xc0 run as BIP 342 tapscript.

HashCover's P2MR is BIP 360 (version 0.13.0) as its reference implementation
(bitcoin-hashcover/bitcoin 81b42da2ec) has it: leaves of version 0xc0 run as
BIP 342 tapscript, at every depth of the tree, including a tree of a single
leaf. With the hashcover deployment, this branch's P2MR (witness v2) does the
same, and OP_CHECKSHRINCS (bip-checkshrincs) works there as it does in Taproot.
Its leaf versions 0xc2 (PQC) and 0xc4 (ECC) keep their rules: where the
reference leaves 0xc2 undefined (it succeeds unexecuted), it is the PQC leaf
version here.

The cases after activation are those of feature_p2mr.py in the reference
implementation, with an undefined leaf version 0xc6 for its "future" leaf (its
0xc2), and the cases where this branch's 0xc2 differs. Before them, this test
checks the activation at height 1850, the height of SHRINCSnet: until then
P2MR leaves of version 0xc0 are of an unknown version, and anyone can spend them.
"""

import hashlib

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.crypto import p521_tapscript, shrincs
from test_framework.key import (
    TaggedHash,
    compute_xonly_pubkey,
    generate_privkey,
    sign_schnorr,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ser_string,
)
from test_framework.script import (
    ANNEX_TAG,
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    OP_2,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_CHECKSHRINCS,
    OP_DROP,
    OP_FALSE,
    OP_NUMEQUAL,
    TaprootSignatureHash,
    taproot_tree_helper,
)
from test_framework.p2mr import LEAF_VERSION_PQC
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

HASHCOVER_HEIGHT = 1850
P521_HEIGHT = 7000
AMOUNT = 100_000
FEE = 10_000

ERR_SIG = "Invalid Schnorr signature"
ERR_MISMATCH = "Witness program hash mismatch"
ERR_CONTROL_SIZE = "Invalid Taproot control block size"
ERR_CONTROL_BIT = "The lowest bit of the first byte of a P2MR control block must be set"
ERR_SHRINCS_SIG = "Invalid SHRINCS signature"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_PUSH_SIZE = "Push value size limit exceeded"
ERR_STACK_SIZE = "Stack size limit exceeded"
ERR_CLEANSTACK = "Stack size must be exactly one after execution"
NONSTD_LEAF_VERSION = "Taproot version reserved for soft-fork upgrades"
NONSTD_DEPTH_ZERO = "P2MR script trees of a single leaf are reserved for soft-fork upgrades"
# A leaf version that neither the reference nor this branch defines.
LEAF_VERSION_FUTURE = 0xc6


class Tree:
    """A P2MR output (witness v2) of the given (name, script[, leaf version]) leaves."""

    def __init__(self, scripts):
        leaves, root = taproot_tree_helper(scripts)
        self.leaves = {name: (version, script, branch) for name, version, script, branch, _ in leaves}
        self.spk = CScript([OP_2, root])

    def control(self, name):
        version, _, branch = self.leaves[name]
        return bytes([version | 1]) + branch


class PathTree:
    """A P2MR output of one leaf under a Merkle path of the given sibling hashes."""

    def __init__(self, name, script, path):
        k = TaggedHash("TapLeaf", bytes([LEAF_VERSION_TAPSCRIPT]) + ser_string(script))
        for e in path:
            k = TaggedHash("TapBranch", min(k, e) + max(k, e))
        self.leaves = {name: (LEAF_VERSION_TAPSCRIPT, script, b"".join(path))}
        self.spk = CScript([OP_2, k])

    def control(self, name):
        version, _, branch = self.leaves[name]
        return bytes([version | 1]) + branch


class HashCoverP2MRTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=hashcover@{HASHCOVER_HEIGHT}", "-testactivationheight=p2mr@1",
                            "-acceptnonstdtxn=0"]]
        # Stateless SHRINCS signing is slow in Python.
        self.rpc_timeout = 240

    def block_submit(self, txs, err, msg):
        """err None: the block must be accepted; else rejected with err in the reason."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime=node.getblock(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        res = node.submitblock(block.serialize().hex())
        if err is None:
            assert_equal(res, None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
        else:
            assert res is not None and err in res, f"{msg}: expected '{err}', got {res}"
            assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"  height {height}: {'accepted' if err is None else 'rejected'}: {msg}")

    def fund(self, tree, count):
        """count confirmed outputs to tree's scriptPubKey."""
        node = self.nodes[0]
        utxos = []
        for _ in range(count):
            res = self.wallet.send_to(from_node=node, scriptPubKey=tree.spk, amount=AMOUNT)
            utxos.append((COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, tree.spk)))
        self.generate(node, 1)
        return iter(utxos)

    def spend(self, utxo):
        tx = CTransaction()
        tx.vin = [CTxIn(utxo[0])]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, self.wallet.get_output_script())]
        return tx, [utxo[1]]

    @staticmethod
    def sighash(tx, spent, tree, name, key_version=0, annex=None):
        version, script, _ = tree.leaves[name]
        return TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=script, leaf_ver=version,
                                    codeseparator_pos=0xffffffff, annex=annex, key_version=key_version)

    def build(self, utxos, tree, name, make_stack, *, control=None, annex=None):
        tx, spent = self.spend(next(utxos))
        _, script, _ = tree.leaves[name]
        stack = make_stack(tx, spent) + [bytes(script), tree.control(name) if control is None else control]
        if annex is not None:
            stack.append(annex)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        return tx

    def attempt(self, utxos, tree, name, make_stack, err, msg, *, control=None, annex=None):
        self.block_submit([self.build(utxos, tree, name, make_stack, control=control, annex=annex)], err, msg)

    def mempool(self, tx):
        return self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 101)

        sk = generate_privkey()
        pk = compute_xonly_pubkey(sk)[0]
        sk2 = generate_privkey()
        pk2 = compute_xonly_pubkey(sk2)[0]

        def schnorr(tree, name, annex=None):
            return lambda tx, sp: [sign_schnorr(sk, self.sighash(tx, sp, tree, name, annex=annex), bytes(32))]

        tree = Tree([("secp", CScript([pk, OP_CHECKSIG])),
                     [("drop", CScript([OP_DROP, pk, OP_CHECKSIG])),
                      [("future", CScript([OP_FALSE]), LEAF_VERSION_FUTURE),
                       ("pqc", CScript([OP_FALSE]), LEAF_VERSION_PQC)]]])
        assert_equal(node.decodescript(tree.spk.hex())["type"], "witness_v2_p2mr")
        single_early = Tree([("leaf", CScript([pk, OP_CHECKSIG]))])

        self.log.info(f"Before height {HASHCOVER_HEIGHT}: P2MR leaves of version 0xc0 are of an unknown version")
        early = self.fund(tree, 4)
        early_single = self.fund(single_early, 2)
        self.attempt(early, tree, "secp", lambda tx, sp: [b"\x01" * 64], None, "an invalid signature: anyone can spend")
        self.attempt(early_single, single_early, "leaf", lambda tx, sp: [b"\x01" * 64], None,
                     "a tree of one leaf of version 0xc0: anyone can spend")
        self.mine_to(HASHCOVER_HEIGHT - 2)
        valid = self.build(early, tree, "secp", schnorr(tree, "secp"))
        res = self.mempool(valid)
        assert not res["allowed"] and NONSTD_LEAF_VERSION in res["reject-reason"], res
        valid_single = self.build(early_single, single_early, "leaf", lambda tx, sp: [sign_schnorr(sk, self.sighash(tx, sp, single_early, "leaf"), bytes(32))])
        res = self.mempool(valid_single)
        assert not res["allowed"] and NONSTD_DEPTH_ZERO in res["reject-reason"], res
        self.attempt(early, tree, "secp", lambda tx, sp: [b""], None, f"block {HASHCOVER_HEIGHT - 1}: an empty signature still spends")

        self.log.info(f"Tip {HASHCOVER_HEIGHT - 1}: the mempool takes the rules of block {HASHCOVER_HEIGHT}")
        res = self.mempool(valid)
        assert res["allowed"], res
        res = self.mempool(valid_single)
        assert res["allowed"], res
        bad = self.build(early, tree, "secp", lambda tx, sp: [b"\x01" * 64])
        res = self.mempool(bad)
        assert not res["allowed"] and ERR_SIG in res["reject-reason"], res
        self.block_submit([bad], ERR_SIG, f"block {HASHCOVER_HEIGHT}: the invalid signature no longer spends")
        node.sendrawtransaction(valid.serialize().hex())
        node.sendrawtransaction(valid_single.serialize().hex())
        self.generate(node, 1)
        assert_equal(node.getblockcount(), HASHCOVER_HEIGHT)
        assert_equal(node.getrawmempool(), [])

        self.log.info("Script tree of depth 2: tapscript leaves run, undefined leaf versions succeed")
        utxos = self.fund(tree, 11)
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), None, "secp256k1 key, valid signature")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b"\x01" * 64], ERR_SIG, "secp256k1 key, invalid signature")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b""], ERR_EVAL_FALSE, "secp256k1 key, empty signature leaves false")
        self.attempt(utxos, tree, "future", lambda tx, sp: [], None, "leaf version 0xc6 succeeds unexecuted")
        bad_bit = bytes([tree.control("secp")[0] & 0xfe]) + tree.control("secp")[1:]
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_CONTROL_BIT, "lowest bit of the control byte unset",
                     control=bad_bit)
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_CONTROL_SIZE, "control block of 1 + 32m + 1 bytes",
                     control=tree.control("secp") + b"\x00")
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_MISMATCH, "control block with a Taproot internal key",
                     control=tree.control("secp")[:1] + pk + tree.control("secp")[1:])
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_MISMATCH, "Merkle path of another leaf",
                     control=tree.control("future"))
        annex = bytes([ANNEX_TAG])
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_SIG, "with an annex the signature does not cover",
                     annex=annex)
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp", annex), None, "with an annex the signature covers",
                     annex=annex)
        self.attempt(utxos, tree, "future", lambda tx, sp: [], None, "leaf version 0xc6 with an annex",
                     annex=bytes([ANNEX_TAG, 1]))

        self.log.info("Leaf version 0xc2 is this branch's PQC leaf version, which the reference leaves undefined")
        utxos = self.fund(tree, 2)
        self.attempt(utxos, tree, "pqc", lambda tx, sp: [], ERR_EVAL_FALSE, "leaf version 0xc2 runs, as the PQC leaf version")
        self.attempt(utxos, tree, "pqc", lambda tx, sp: [b"\x01" * 521] * 1001, ERR_STACK_SIZE,
                     "leaf version 0xc2 has tapscript's limit of 1000 initial stack elements")
        pqc_single = Tree([("pqc", CScript([OP_FALSE]), LEAF_VERSION_PQC)])
        utxos = self.fund(pqc_single, 1)
        self.attempt(utxos, pqc_single, "pqc", lambda tx, sp: [], None, "a tree of one leaf of version 0xc2 is still anyone-can-spend")

        self.log.info("Script tree of depth 0: its one leaf runs too (BIP 360 0.13.0)")
        nofn = [pk2, OP_CHECKSIG, pk, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]
        single = Tree([("leaf", CScript(nofn))])
        assert_equal(single.control("leaf"), bytes([LEAF_VERSION_TAPSCRIPT | 1]))
        utxos = self.fund(single, 3)

        def both(tx, sp):
            msg = self.sighash(tx, sp, single, "leaf")
            return [sign_schnorr(sk, msg, bytes(32)), sign_schnorr(sk2, msg, bytes(32))]
        self.attempt(utxos, single, "leaf", both, None, "2-of-2 of secp256k1 keys")
        self.attempt(utxos, single, "leaf", lambda tx, sp: [b"", b""], ERR_EVAL_FALSE, "empty signatures leave 0")
        self.attempt(utxos, single, "leaf", lambda tx, sp: [b"\x01" * 64, b""], ERR_SIG, "invalid signature")

        self.shrincs_keys()

        self.log.info("Tapscript's consensus limits apply unchanged, as in a Taproot script path")
        utxos = self.fund(tree, 4)
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b"\x01" * 521] + schnorr(tree, "secp")(tx, sp), ERR_PUSH_SIZE,
                     "an initial stack element of 521 bytes")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b""] * 1000 + schnorr(tree, "secp")(tx, sp), ERR_STACK_SIZE,
                     "1001 initial stack elements")
        self.attempt(utxos, tree, "future", lambda tx, sp: [b"\x01" * 521] * 1001, None,
                     "leaf version 0xc6 is not tapscript, so no limit applies")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b"\x01" * 520] * 998 + schnorr(tree, "secp")(tx, sp), ERR_CLEANSTACK,
                     "999 initial stack elements of 520 bytes run (the key push makes 1000)")
        deep_path = [bytes([i]) * 32 for i in range(128)]
        deep = PathTree("deep", CScript([pk, OP_CHECKSIG]), deep_path)
        utxos = self.fund(deep, 2)
        self.attempt(utxos, deep, "deep", schnorr(deep, "deep"), None, "a Merkle path of 128 nodes")
        self.attempt(utxos, deep, "deep", schnorr(deep, "deep"), ERR_CONTROL_SIZE, "a Merkle path of 129 nodes",
                     control=deep.control("deep") + bytes(32))

        self.log.info("Witness stacks too small for a script path")
        utxos = self.fund(tree, 2)
        for stack, msg in (([tree.control("future")], "one element"),
                           ([tree.control("future"), bytes([ANNEX_TAG])], "two elements, the last an annex")):
            tx, spent = self.spend(next(utxos))
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = stack
            self.block_submit([tx], ERR_MISMATCH, msg)

        self.log.info("Relay: spends of leaves of version 0xc0 are standard, with Taproot's tapscript stack item limit of 80 bytes")
        utxos = self.fund(tree, 4)
        res = self.mempool(self.build(utxos, tree, "secp", schnorr(tree, "secp")))
        assert res["allowed"], res
        res = self.mempool(self.build(utxos, tree, "drop", lambda tx, sp: schnorr(tree, "drop")(tx, sp) + [b"\x01" * 81]))
        assert_equal(res["reject-reason"], "bad-witness-nonstandard")
        res = self.mempool(self.build(utxos, tree, "secp", schnorr(tree, "secp", annex), annex=annex))
        assert_equal(res["reject-reason"], "bad-witness-nonstandard")
        res = self.mempool(self.build(utxos, tree, "future", lambda tx, sp: []))
        assert not res["allowed"] and NONSTD_LEAF_VERSION in res["reject-reason"], res

        self.p521_keys()

    def p521_keys(self):
        """Exercise both leaves across the independent P-521 tapscript activation."""
        node = self.nodes[0]
        assert "p521" not in node.getdeploymentinfo()["deployments"]
        self.restart_node(0, self.extra_args[0] + [f"-testactivationheight=p521@{P521_HEIGHT}"])
        primary = (3).to_bytes(66, "big")
        backup = (4).to_bytes(66, "big")
        sk = generate_privkey()
        pk = compute_xonly_pubkey(sk)[0]
        sh_sk, sh_pk = shrincs.shrincs_keygen(hashlib.sha384(b"p521").digest(), bytes([0, 4]))
        tree = Tree([
            ("primary", CScript([p521_tapscript.pubkey_gen(primary), OP_CHECKSIG])),
            ("backup", CScript([pk, OP_CHECKSIGVERIFY, p521_tapscript.pubkey_gen(backup), OP_CHECKSIGVERIFY,
                                sh_pk, OP_CHECKSHRINCS])),
        ])
        utxos = self.fund(tree, 4)

        def single(tx, spent):
            return [p521_tapscript.sign(self.sighash(tx, spent, tree, "primary", key_version=4), primary)]

        def triple(tx, spent):
            def digest(version):
                return self.sighash(tx, spent, tree, "backup", key_version=version)
            return [shrincs.shrincs_sign(digest(3), b"bitcoin/tapscript", sh_sk, None, None),
                    p521_tapscript.sign(digest(4), backup), sign_schnorr(sk, digest(0), bytes(32))]

        self.mine_to(P521_HEIGHT - 2)
        valid = self.build(utxos, tree, "primary", single)
        assert not node.getdeploymentinfo()["deployments"]["p521"]["active"]
        assert "Public key version reserved" in self.mempool(valid)["reject-reason"]
        self.attempt(utxos, tree, "primary", lambda tx, sp: [bytes(132)], None, "unknown key before activation")

        assert_equal(node.getdeploymentinfo()["deployments"]["p521"], {"type": "buried", "active": True, "height": P521_HEIGHT})
        assert self.mempool(valid)["allowed"]
        invalid = self.build(utxos, tree, "primary", lambda tx, sp: [bytes(132)])
        assert "Invalid P-521 signature" in self.mempool(invalid)["reject-reason"]
        self.block_submit([invalid], "Invalid P-521 signature", "bad signature at activation")
        invalid.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(134)
        assert_equal(self.mempool(invalid)["reject-reason"], "bad-witness-nonstandard")
        self.block_submit([invalid], "Invalid P-521 signature size", "oversized signature at activation")
        self.block_submit([valid], None, "P-521 at activation")
        assert "P521" in node.getdeploymentinfo()["script_flags"]

        mixed = self.build(utxos, tree, "backup", triple)
        stack = mixed.wit.vtxinwit[0].scriptWitness.stack
        for i, error in enumerate([ERR_SHRINCS_SIG, "Invalid P-521 signature", ERR_SIG]):
            sig = stack[i]
            stack[i] = sig[:-1] + bytes([sig[-1] ^ 1])
            self.block_submit([mixed], error, "each of the three signatures is required")
            stack[i] = sig
        assert self.mempool(mixed)["allowed"]
        self.block_submit([mixed], None, "secp256k1, packed P-521 and stateless SHRINCS")

    def mine_to(self, height):
        node = self.nodes[0]
        self.generate(node, height - node.getblockcount())
        assert_equal(node.getblockcount(), height)

    def shrincs_keys(self):
        """SHRINCS keys and OP_CHECKSHRINCS (bip-checkshrincs) in P2MR leaves, as in Taproot script paths."""
        sk = generate_privkey()
        pk = compute_xonly_pubkey(sk)[0]
        sh_sk, sh_pk = shrincs.shrincs_keygen(hashlib.sha384(b"p2mr").digest(), bytes([0, 4]))

        def shrincs_sig(tree, name, counter):
            return lambda tx, sp: [shrincs.shrincs_sign(self.sighash(tx, sp, tree, name, key_version=0x03), b"bitcoin/tapscript",
                                                        sh_sk, counter, None)]

        self.log.info("SHRINCS keys run in P2MR leaves")
        tree = Tree([("shrincs", CScript([sh_pk, OP_CHECKSHRINCS])),
                     ("shrincs2", CScript([sh_pk, OP_CHECKSHRINCS, pk, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]))])
        utxos = self.fund(tree, 5)
        res = self.mempool(self.build(utxos, tree, "shrincs", shrincs_sig(tree, "shrincs", 2)))
        assert res["allowed"], res
        self.log.info("  relay: a SHRINCS signature in a 0xc0 leaf with OP_CHECKSHRINCS* is standard (a SHRINCSnet policy)")
        self.attempt(utxos, tree, "shrincs", shrincs_sig(tree, "shrincs", 0), None, "SHRINCS key, stateful signature")
        self.attempt(utxos, tree, "shrincs", shrincs_sig(tree, "shrincs", None), None, "SHRINCS key, stateless signature (5777 bytes)")
        self.attempt(utxos, tree, "shrincs", lambda tx, sp: [bytes([254]) + b"\x01" * 547], ERR_SHRINCS_SIG, "SHRINCS key, invalid signature")

        def both(tx, sp):
            return [sign_schnorr(sk, self.sighash(tx, sp, tree, "shrincs2"), bytes(32))] + shrincs_sig(tree, "shrincs2", 1)(tx, sp)
        self.attempt(utxos, tree, "shrincs2", both, None, "2-of-2 of SHRINCS and secp256k1 keys")


if __name__ == '__main__':
    HashCoverP2MRTest(__file__).main()
