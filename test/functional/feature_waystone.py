#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Waystone outputs and Wayscript (BitcoinWaystone/bips), in witness v3 instead of v2.

Spends with real signatures go in blocks, next to Hashstone's rules for witness v2, which also uses
leaf version 0xc2. The signatures and messages are made by test_framework/waystone.py. Rules that need
no real signature are in src/test/wayscript_tests.cpp.
"""

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import (
    CScript,
    OP_0,
    OP_1,
    OP_2,
    OP_2DUP,
    OP_4,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_CODESEPARATOR,
    OP_DROP,
    OP_DUP,
    OP_EQUAL,
    OP_NUMEQUAL,
    OP_SIZE,
    OP_SWAP,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    TaprootSignatureHash,
)
from test_framework.key import TaggedHash, sign_schnorr
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet
from test_framework.waystone import (
    SECP256K1,
    SECP521R1,
    SHRINCS,
    WayscriptKey,
    wayscript_msg,
    waystone_script,
    waystone_tree,
)

AMOUNT = 100_000
FEE = 20_000
ACP = SIGHASH_ANYONECANPAY

ERR_SIG = "Invalid Wayscript signature"
ERR_SIG_SIZE = "Invalid Wayscript signature size for its key type"
ERR_HASHTYPE = "Invalid Wayscript signature hash type"
ERR_KEY_SIZE = "Invalid Wayscript public key size for its key type"
ERR_LARGE = "Opcode reads or copies a stack element over 520 bytes in Wayscript"
ERR_WEIGHT = "Too much signature validation relative to witness weight"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_WITNESS_VERSION = "Witness version reserved for soft-fork upgrades"


class Spend:
    """One input: the leaf it spends, and a function from (tx, spent, index) to the initial stack."""

    def __init__(self, leaf, stack, annex=None, script_pubkey=None):
        self.leaf = leaf
        self.stack = stack
        self.annex = annex
        self.script_pubkey = script_pubkey


class WaystoneTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def submit(self, txs, err, msg):
        """err None: the block must be accepted; else rejected with exactly this script error."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), ntime=node.getblock(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        res = node.submitblock(block.serialize().hex())
        if err is None:
            assert_equal((msg, res), (msg, None))
        else:
            assert res is not None and f"({err})" in res, f"{msg}: expected '({err})', got {res}"
        self.log.info(f"  {'accepted' if err is None else 'rejected'}: {msg}")

    def output(self, tree):
        leaves, root = waystone_tree(tree)
        for leaf in leaves:
            leaf.script_pubkey = waystone_script(root)
        return leaves

    def build(self, spends, outputs=1):
        """A signed transaction. All annexes are set before the first signature is made."""
        tx = CTransaction()
        tx.version = 2
        spent = []
        fund = CTransaction()
        for s in spends:
            fund.vout.append(CTxOut(AMOUNT, s.script_pubkey or s.leaf.script_pubkey))
        utxo = self.wallet.get_utxo()
        fund.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]))]
        fund.vout.append(CTxOut(int(utxo["value"] * 100_000_000) - AMOUNT * len(spends) - FEE, self.wallet.get_output_script()))
        self.wallet.sign_tx(fund)
        for i, s in enumerate(spends):
            tx.vin.append(CTxIn(COutPoint(fund.txid_int, i), nSequence=0xffffffff - i))
            tx.wit.vtxinwit.append(CTxInWitness())
            spent.append(fund.vout[i])
            # A placeholder in the shape of the final witness, so that messages see the annexes.
            tx.wit.vtxinwit[i].scriptWitness.stack = self.tail(s)
        for i in range(outputs):
            tx.vout.append(CTxOut((AMOUNT * len(spends) - FEE) // outputs, self.wallet.get_output_script()))
        for i, s in enumerate(spends):
            tx.wit.vtxinwit[i].scriptWitness.stack = s.stack(tx, spent, i) + self.tail(s)
        return fund, tx

    def tail(self, s):
        return [s.leaf.script, s.leaf.control] + ([] if s.annex is None else [s.annex]) if s.leaf else []

    def check(self, spends, err, msg, **kwargs):
        if not isinstance(spends, list):
            spends = [spends]
        fund, tx = self.build(spends, **kwargs)
        self.submit([fund, tx], err, msg)

    def signer(self, key, leaf, hash_type=SIGHASH_ALL, *, tweak=lambda sig: sig, codesep=0xffffffff, **kwargs):
        """The stack function of a leaf that takes one signature."""
        return lambda tx, spent, i: [tweak(key.sign(wayscript_msg(tx, spent, i, hash_type, leaf, key.pubkey, codesep), hash_type, **kwargs))]

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 240)
        assert_equal(self.nodes[0].getdeploymentinfo()["deployments"]["waystone"], {"type": "buried", "active": True, "height": 1})
        self.keys = {t: WayscriptKey(t, bytes([t])) for t in (0x01, 0x02, 0x03, 0x40, 0x41, 0x42, 0x43)}
        self.test_key_types()
        self.test_messages()
        self.test_annexes()
        self.test_hybrids()
        self.test_scripts()
        self.test_side_by_side()
        self.test_policy()
        self.test_activation()

    def test_key_types(self):
        self.log.info("Every key type, with stateful and stateless SHRINCS signatures, and every hash type")
        for t, key in self.keys.items():
            leaf, _ = self.output([CScript([key.pubkey, OP_CHECKSIG]), CScript([OP_1])])
            for stateless in ([False, True] if t & SHRINCS else [False]):
                self.check(Spend(leaf, self.signer(key, leaf, stateless=stateless)), None, f"key type {t:#04x}, stateless {stateless}")

            def flip(pos):
                return lambda sig: sig[:pos] + bytes([sig[pos] ^ 1]) + sig[pos + 1:]
            for pos in (0, 70, -2):
                if pos == 0 and t == SHRINCS:
                    continue  # the first byte determines the size
                if pos == 70 and t == SECP256K1:
                    continue
                self.check(Spend(leaf, self.signer(key, leaf, tweak=flip(pos))), ERR_SIG, f"key type {t:#04x}, changed byte {pos}")
            self.check(Spend(leaf, self.signer(key, leaf, tweak=lambda sig: sig[:-1])), ERR_SIG_SIZE, f"key type {t:#04x}, no hash type byte")
            self.check(Spend(leaf, self.signer(key, leaf, tweak=lambda sig: sig[:-1] + b"\x00")), ERR_HASHTYPE, f"key type {t:#04x}, hash type 0x00")

        key = self.keys[SECP256K1 | SECP521R1]
        leaf, = self.output(CScript([key.pubkey, OP_CHECKSIG]))
        plain, = self.output(CScript([OP_1]))
        for ht in (SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE):
            for acp in (0, ACP):
                self.check([Spend(plain, lambda *_: []), Spend(leaf, self.signer(key, leaf, ht | acp))], None, f"hash type {ht | acp:#04x}", outputs=2)
        self.check([Spend(plain, lambda *_: []), Spend(leaf, self.signer(key, leaf, SIGHASH_SINGLE))], ERR_HASHTYPE, "SIGHASH_SINGLE without an output")

        self.log.info("Unknown key types take any signature, and defined ones need key data of their size")
        pub = self.keys[0x01].pubkey
        for t in (0x00, 0x04, 0x05, 0x80, 0xc0, 0xff):
            leaf, = self.output(CScript([bytes([t]) + pub[1:], OP_CHECKSIG]))
            self.check(Spend(leaf, lambda *_: [b"\x07"]), None, f"unknown key type {t:#04x}")
            self.check(Spend(leaf, lambda *_: [b""]), ERR_EVAL_FALSE, f"unknown key type {t:#04x}, empty signature")
        leaf, = self.output(CScript([pub[:-1], OP_CHECKSIG]))
        self.check(Spend(leaf, lambda *_: [bytes([1]) * 65]), ERR_KEY_SIZE, "a secp256k1 key without its last byte")

    def test_messages(self):
        self.log.info("What a signature commits to")
        key, other = self.keys[SECP256K1], WayscriptKey(SECP256K1, b"other")
        script = CScript([key.pubkey, OP_CHECKSIG])
        # The same leaf at depths 1 and 2.
        shallow, deep, _ = self.output([script, [script, CScript([OP_1])]])
        self.check(Spend(shallow, self.signer(key, shallow)), None, "leaf at depth 1")
        self.check(Spend(deep, self.signer(key, deep)), None, "the same leaf at depth 2")
        self.check(Spend(deep, self.signer(key, shallow)), ERR_SIG, "a signature for the other Merkle path")

        def bip342(tx, spent, i):
            msg = TaprootSignatureHash(tx, spent, SIGHASH_ALL, i, scriptpath=True, leaf_script=CScript(shallow.script), leaf_ver=0xc2, codeseparator_pos=0xffffffff)
            return [sign_schnorr(key.secp256k1, msg) + b"\x01"]
        self.check(Spend(shallow, bip342), ERR_SIG, "a signature of the BIP 342 message")
        self.check(Spend(shallow, self.signer(other, shallow)), ERR_SIG, "a signature by another key")

        leaf, = self.output(CScript([OP_1, OP_DROP, OP_CODESEPARATOR, key.pubkey, OP_CHECKSIG]))
        self.check(Spend(leaf, self.signer(key, leaf, codesep=2)), None, "OP_CODESEPARATOR position")
        self.check(Spend(leaf, self.signer(key, leaf)), ERR_SIG, "a wrong OP_CODESEPARATOR position")

        leaf, = self.output(CScript([self.keys[SHRINCS].pubkey, OP_CHECKSIG]))
        self.check(Spend(leaf, self.signer(self.keys[SHRINCS], leaf, ctx=b"bitcoin/tapscript")), ERR_SIG, "a SHRINCS signature with Hashstone's context")

        fund, tx = self.build([Spend(shallow, self.signer(key, shallow))])
        tx.vout[0].nValue -= 1
        self.submit([fund, tx], ERR_SIG, "a changed output")

    def test_annexes(self):
        self.log.info("Annexes")
        key = self.keys[SECP256K1]
        leaf, = self.output(CScript([key.pubkey, OP_CHECKSIG]))
        plain, = self.output(CScript([OP_1]))
        undefined, = self.output((0xc0, CScript([OP_1])))
        empty = lambda *_: []  # noqa: E731
        for annex in (b"\x50", b"\x50" + bytes(300)):
            for ht in (SIGHASH_ALL, SIGHASH_ALL | ACP):
                self.check(Spend(leaf, self.signer(key, leaf, ht), annex=annex), None, f"own annex of {len(annex)} bytes, hash type {ht:#04x}")

        def swap_annex(index, annex, ht, err, msg, other=plain, before=None):
            """Sign input 0 with annex before at input index, and then replace that annex."""
            spends = [Spend(leaf, self.signer(key, leaf, ht)), Spend(other, empty)]
            spends[index].annex = before
            fund, tx = self.build(spends)
            stack = tx.wit.vtxinwit[index].scriptWitness.stack
            if before is not None:
                stack.pop()
            if annex is not None:
                stack.append(annex)
            self.submit([fund, tx], err, msg)
        for ht in (SIGHASH_ALL, SIGHASH_ALL | ACP):
            swap_annex(0, b"\x50", ht, ERR_SIG, f"added own annex, hash type {ht:#04x}")
            swap_annex(0, None, ht, ERR_SIG, f"removed own annex, hash type {ht:#04x}", before=b"\x50")
            for name, other in (("Wayscript", plain), ("undefined leaf version", undefined)):
                err = None if ht & ACP else ERR_SIG
                swap_annex(1, b"\x50", ht, err, f"added annex of another input ({name}), hash type {ht:#04x}", other)
                swap_annex(1, None, ht, err, f"removed annex of another input ({name}), hash type {ht:#04x}", other, before=b"\x50")
                swap_annex(1, b"\x50\x01", ht, err, f"changed annex of another input ({name}), hash type {ht:#04x}", other, before=b"\x50\x02")

        # Inputs of other types do not count: P2MR in witness v2, an unknown witness version, and P2A.
        p2mr_script = CScript([OP_1])
        p2mr = CScript([OP_2, TaggedHash("TapLeaf", b"\xc2\x01\x51")])
        for name, script_pubkey, stack in (
            ("P2MR in witness v2", p2mr, [bytes(p2mr_script), b"\xc3", b"\x50\x01"]),
            ("witness v4", CScript([OP_4, b"\x01" * 32]), [b"", b"\x50\x01"]),
            ("P2A", CScript([OP_1, b"\x4e\x73"]), [b"", b"\x50\x01"]),
        ):
            self.check([Spend(leaf, self.signer(key, leaf)), Spend(None, lambda *_, stack=stack: stack, script_pubkey=script_pubkey)], None, f"{name} input that ends in 0x50")

    def test_hybrids(self):
        self.log.info("Components of hybrid signatures")
        key = self.keys[SECP256K1 | SECP521R1 | SHRINCS]
        leaf, = self.output(CScript([key.pubkey, OP_CHECKSIG]))

        def parts(change):
            def stack(tx, spent, i):
                msg = wayscript_msg(tx, spent, i, SIGHASH_ALL, leaf, key.pubkey)
                return [b"".join(change(msg, key.sign_components(msg))) + b"\x01"]
            return stack
        self.check(Spend(leaf, parts(lambda _, sigs: sigs)), None, "all components")

        def independent(msg, sigs):
            # Every component signs the same message.
            out = []
            for bit in (SECP256K1, SECP521R1, SHRINCS):
                saved, key.key_type = key.key_type, bit
                out += key.sign_components(msg)
                key.key_type = saved
            return out
        self.check(Spend(leaf, parts(independent)), ERR_SIG, "components that do not commit to each other")

        def new_first(msg, sigs):
            return [sign_schnorr(key.secp256k1, msg, aux=b"\x01" * 32)] + sigs[1:]
        self.check(Spend(leaf, parts(new_first)), ERR_SIG, "a replaced valid secp256k1 component")

        two = self.keys[SECP256K1 | SECP521R1]
        secp, p521 = two.components[SECP256K1], two.components[SECP521R1]
        swapped, = self.output(CScript([b"\x03" + p521 + secp, OP_CHECKSIG]))
        self.check(Spend(swapped, self.signer(two, swapped)), ERR_SIG, "component keys in another order")
        two_leaf, = self.output(CScript([two.pubkey, OP_CHECKSIG]))
        self.check(Spend(two_leaf, self.signer(two, two_leaf, tweak=lambda s: s[64:195] + s[:64] + s[195:])), ERR_SIG, "component signatures in another order")

        # Two hybrid keys that share their first component: the shared component's signature cannot be reused.
        a, b = WayscriptKey(0x03, b"a"), WayscriptKey(0x03, b"b")
        b.secp256k1 = a.secp256k1
        b.components[SECP256K1] = a.components[SECP256K1]
        b.pubkey = b"\x03" + b.components[SECP256K1] + b.components[SECP521R1]
        both, = self.output(CScript([a.pubkey, OP_CHECKSIGVERIFY, b.pubkey, OP_CHECKSIG]))

        def sign_both(tx, spent, i):
            return [k.sign(wayscript_msg(tx, spent, i, SIGHASH_ALL, both, k.pubkey)) for k in (b, a)]

        def reuse(tx, spent, i):
            msg = wayscript_msg(tx, spent, i, SIGHASH_ALL, both, a.pubkey)
            return [b.sign(msg), a.sign(msg)]
        self.check(Spend(both, sign_both), None, "two hybrid keys that share a component")
        self.check(Spend(both, reuse), ERR_SIG, "the shared component's signature for the other key")

        k = self.keys[SECP521R1]
        p521_leaf, = self.output(CScript([k.pubkey, OP_CHECKSIG]))

        self.check(Spend(p521_leaf, self.signer(k, p521_leaf, tweak=lambda sig: bytes([sig[0] ^ 0x20]) + sig[1:])), ERR_SIG, "a reserved header bit")

    def test_scripts(self):
        self.log.info("Multisig, large elements and the budget")
        keys = [self.keys[t] for t in (0x01, 0x02, 0x40)]
        leaf, = self.output(CScript([keys[0].pubkey, OP_CHECKSIG, keys[1].pubkey, OP_CHECKSIGADD, keys[2].pubkey, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]))
        for missing, err in ((0, None), (1, None), (2, None), (None, ERR_EVAL_FALSE)):
            def stack(tx, spent, i, missing=missing):
                return [b"" if n == missing else k.sign(wayscript_msg(tx, spent, i, SIGHASH_ALL, leaf, k.pubkey)) for n, k in reversed(list(enumerate(keys)))]
            self.check(Spend(leaf, stack), err, f"2-of-3 without signature {missing}")

        key = self.keys[SHRINCS]
        for ops, err in (([OP_SIZE, OP_DROP], None), ([OP_1, OP_SWAP, OP_DUP, OP_DROP], ERR_LARGE), ([OP_1, OP_SWAP, OP_SWAP, OP_DROP], None), ([OP_DUP, OP_DUP, OP_EQUAL, OP_DROP], ERR_LARGE)):
            leaf, = self.output(CScript(ops + [key.pubkey, OP_CHECKSIG]))
            self.check(Spend(leaf, self.signer(key, leaf)), err, f"SHRINCS signature under {ops}")

        # A signature that is checked again costs again, and its own bytes pay for one check only.
        key = self.keys[SECP521R1]
        for n, err in ((1, None), (2, ERR_WEIGHT)):
            leaf, = self.output(CScript([key.pubkey] + [OP_2DUP, OP_CHECKSIGVERIFY] * (n - 1) + [OP_CHECKSIG]))
            size = len(leaf.script) + 132 + 5
            assert_equal(size < 131 * n, err is not None)
            self.check(Spend(leaf, self.signer(key, leaf)), err, f"{n} secp521r1 checks with a witness of {size} bytes")

    def test_side_by_side(self):
        self.log.info("The same tree in witness v2 (Hashstone) and v3 (Waystone)")
        key = self.keys[SECP256K1]
        script = CScript([key.pubkey, OP_CHECKSIG])
        leaf, = self.output(script)
        v2 = CScript([OP_2, bytes(leaf.script_pubkey[2:])])
        # Hashstone reads a 33-byte key as one of an unknown type, so anyone can spend it there.
        junk = [b"\x07", leaf.script]
        self.check([Spend(None, lambda *_: junk + [b"\xc3"], script_pubkey=v2)], None, "a Wayscript key in witness v2 takes any signature")
        self.check([Spend(leaf, lambda *_: [b"\x07" * 65])], ERR_HASHTYPE, "in witness v3 it does not")

        # And a Hashstone key would be of an unknown type in witness v3, or fail.
        bare = CScript([b"\x99" + bytes(31), OP_CHECKSIG])
        bare_leaf, = self.output(bare)
        self.check([Spend(bare_leaf, lambda *_: [b"\x07"])], None, "a key without key type byte in witness v3 takes any signature")

        # One transaction that spends both.
        x = key.components[SECP256K1]
        hs_script = CScript([x, OP_CHECKSIG])
        hs_spk = CScript([OP_2, TaggedHash("TapLeaf", b"\xc2" + bytes([len(hs_script)]) + bytes(hs_script))])

        def hashstone(tx, spent, i):
            msg = TaprootSignatureHash(tx, spent, 0, i, scriptpath=True, leaf_script=hs_script, leaf_ver=0xc2, codeseparator_pos=0xffffffff)
            return [sign_schnorr(key.secp256k1, msg), bytes(hs_script), b"\xc3"]
        self.check([Spend(leaf, self.signer(key, leaf)), Spend(None, hashstone, script_pubkey=hs_spk)], None, "both in one transaction")

        decoded = self.nodes[0].decodescript(leaf.script_pubkey.hex())
        assert_equal(decoded["type"], "witness_v3_waystone")
        assert decoded["address"].startswith("bcrt1r")
        assert_equal(self.nodes[0].validateaddress(decoded["address"])["scriptPubKey"], leaf.script_pubkey.hex())

    def test_policy(self):
        self.log.info("Relay policy")
        node = self.nodes[0]

        def relay(spend, reason, msg):
            fund, tx = self.build([spend])
            node.sendrawtransaction(fund.serialize().hex())
            res = node.testmempoolaccept([tx.serialize().hex()])[0]
            assert res["allowed"] if reason is None else reason in res["reject-reason"], (msg, res)
            if reason is None:
                node.sendrawtransaction(tx.serialize().hex())
            self.generate(node, 1)
            assert_equal(node.getrawmempool(), [])
            self.log.info(f"  {'relayed' if reason is None else 'not relayed'}: {msg}")
        for t, key in self.keys.items():
            leaf, = self.output(CScript([key.pubkey, OP_CHECKSIG]))
            relay(Spend(leaf, self.signer(key, leaf, stateless=bool(t & SHRINCS))), None, f"key type {t:#04x}")
        key = self.keys[SECP256K1]
        leaf, = self.output(CScript([key.pubkey, OP_CHECKSIG]))
        relay(Spend(leaf, self.signer(key, leaf), annex=b"\x50"), "bad-witness-nonstandard", "an annex")
        drop, = self.output(CScript([OP_DROP, OP_1]))
        relay(Spend(drop, lambda *_: [bytes(5973)]), None, "an element of 5973 bytes")
        relay(Spend(drop, lambda *_: [bytes(5974)]), "bad-witness-nonstandard", "an element of 5974 bytes")
        unknown, = self.output(CScript([b"\x05" + bytes(32), OP_CHECKSIG]))
        relay(Spend(unknown, lambda *_: [b"\x07"]), "Public key version reserved for soft-fork upgrades", "an unknown key type")
        undefined, = self.output((0xc0, CScript([OP_1])))
        relay(Spend(undefined, lambda *_: []), "Taproot version reserved for soft-fork upgrades", "an undefined leaf version")

    def test_activation(self):
        self.log.info("Activation")
        node = self.nodes[0]
        height = node.getblockcount() + 5
        false_leaf, = self.output(CScript([OP_0]))
        true_leaf, = self.output(CScript([OP_1]))
        empty = lambda *_: []  # noqa: E731
        pairs = {name: self.build([Spend(leaf, empty)]) for name, leaf in (("false", false_leaf), ("false2", false_leaf), ("true", true_leaf))}
        for fund, _ in pairs.values():
            node.sendrawtransaction(fund.serialize().hex())
        self.generate(node, 1)

        def accept(name):
            res = node.testmempoolaccept([pairs[name][1].serialize().hex()])[0]
            return None if res["allowed"] else res["reject-reason"]

        def restart(*args):
            self.restart_node(0, extra_args=[f"-testactivationheight=waystone@{height}", *args])
            info = node.getdeploymentinfo()["deployments"]
            assert_equal(info["waystone"]["height"], height)
            assert info["hashstone"]["active"]
            return info["waystone"]["active"]

        # Restarting with a later height does not check old blocks again. Blocks from here on follow it.
        assert not restart()
        for name in ("true", "false"):
            assert ERR_WITNESS_VERSION in accept(name)
        assert not restart("-acceptnonstdtxn=1")
        assert_equal(accept("true"), None)
        assert ERR_EVAL_FALSE in accept("false")
        self.submit([pairs["false"][1]], None, "a script that fails, before the activation height")
        assert_equal(node.getblockcount(), height - 3)
        assert not restart()
        self.generate(node, 1)
        assert ERR_WITNESS_VERSION in accept("true")
        self.generate(node, 1)
        assert_equal(node.getblockcount(), height - 1)
        assert node.getdeploymentinfo()["deployments"]["waystone"]["active"]
        assert_equal(accept("true"), None)
        assert ERR_EVAL_FALSE in accept("false2")
        self.submit([pairs["false2"][1]], ERR_EVAL_FALSE, "a script that fails, at the activation height")
        self.submit([pairs["true"][1]], None, "one that succeeds, at the activation height")
        assert_equal(node.getblockcount(), height)


if __name__ == '__main__':
    WaystoneTest(__file__).main()
