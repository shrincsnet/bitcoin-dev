#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test HashCover: OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY and OP_CHECKSHRINCSADD (bip-checkshrincs).

The opcodes verify SHRINCS signatures against 48-byte SHRINCS keys in BIP 342
tapscript (witness v1, leaf version 0xc0), with key_version 0x03 in the BIP 342
signature message and the context "bitcoin/tapscript". A non-empty signature to
a 48-byte key costs 75 validation weight, or 750 when its first byte is 255, the
indicator of a stateless signature. As in OP_CHECKSIG*, an empty key fails the
script and a key of any other size is an unknown type: a non-empty signature
passes, and relay rejects it. Unlike OP_CHECKSIG*, such a check costs no
validation weight.

In a tapscript that contains one of the opcodes, witness elements and pushes
may be up to 6000 bytes instead of 520, and every opcode treats them as any
other element.

The cases after activation are those of feature_checkshrincs.py in the reference
implementation (bitcoin-hashcover/bitcoin 4c336d64cf). Around them, this test
checks the activation of the hashcover deployment at height 1850, the height of
SHRINCSnet, block by block and in the mempool, across a reorganization and a
reindex, and that the leaf versions of P2MR (0xc2, 0xc4) are not changed.

Node 0 enforces HashCover from 1850 and the standardness rules. Node 1 enforces
it from 1850 and accepts non-standard transactions, as a signet miner may.
Node 2 never activates it: it must follow the same chain (a soft fork).
"""

import hashlib

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.crypto import shrincs
from test_framework.key import (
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
    ser_string_vector,
)
from test_framework.p2mr import (
    LEAF_VERSION_PQC,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework.script import (
    CScript,
    CScriptOp,
    OP_0,
    OP_1,
    OP_2,
    OP_2DROP,
    OP_2DUP,
    OP_2OVER,
    OP_2ROT,
    OP_2SWAP,
    OP_3DUP,
    OP_CHECKSHRINCS,
    OP_CHECKSHRINCSADD,
    OP_CHECKSHRINCSVERIFY,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_DUP,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_IF,
    OP_IFDUP,
    OP_NIP,
    OP_NOT,
    OP_NUMEQUAL,
    OP_OVER,
    OP_PICK,
    OP_ROLL,
    OP_ROT,
    OP_SHA256,
    OP_SIZE,
    OP_SWAP,
    OP_TOALTSTACK,
    OP_TRUE,
    OP_TUCK,
    SIGHASH_ALL,
    SIGHASH_SINGLE,
    TaprootSignatureHash,
    taproot_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

# The activation height of HashCover on SHRINCSnet, set here with -testactivationheight.
HASHCOVER_HEIGHT = 1850
AMOUNT = 100_000
FEE = 10_000
CTX = b"bitcoin/tapscript"
KEY_VERSION = 0x03
LARGE = 600  # a witness element larger than MAX_SCRIPT_ELEMENT_SIZE (520)
MAX_ELEMENT = 6000  # MAX_SHRINCS_SCRIPT_ELEMENT_SIZE

ERR_SIG_SIZE = "Invalid SHRINCS signature size"
ERR_HASHTYPE = "Invalid SHRINCS signature hash type"
ERR_SIG = "Invalid SHRINCS signature"
ERR_VERIFY = "Script failed an OP_CHECKSHRINCSVERIFY operation"
ERR_PUSH_SIZE = "Push value size limit exceeded"
ERR_WEIGHT = "Too much signature validation relative to witness weight"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_EMPTY_PUBKEY = "Empty public key in tapscript"
ERR_UPGRADABLE = "Public key version reserved for soft-fork upgrades"
NONSTD_OP_SUCCESS = "OP_SUCCESSx reserved for soft-fork upgrades"
NONSTD_WITNESS = "bad-witness-nonstandard"


class ShrincsKey:
    """A SHRINCS key with an unbalanced tree of 24 stateful leaves, and its signing state."""

    def __init__(self, seed):
        self.seckey, self.pk = shrincs.shrincs_keygen(hashlib.sha384(seed).digest(), bytes([0, 24]))
        self.counter = 0

    def sign(self, msg, *, stateless=False, counter=None, ctx=CTX):
        if not stateless and counter is None:
            counter = self.counter
            self.counter += 1
        sig = shrincs.shrincs_sign(msg, ctx, self.seckey, None if stateless else counter, None)
        assert isinstance(sig, bytes)
        return sig


class HashCoverTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        hashcover = [f"-testactivationheight=hashcover@{HASHCOVER_HEIGHT}", "-testactivationheight=p2mr@1"]
        self.extra_args = [
            hashcover + ["-acceptnonstdtxn=0"],
            hashcover + ["-acceptnonstdtxn=1"],
            ["-testactivationheight=p2mr@1", "-acceptnonstdtxn=0"],
        ]
        # Stateless SHRINCS signing is slow in Python.
        self.rpc_timeout = 240

    def block_submit(self, txs, err, msg):
        """err None: the block must be accepted by node 0, and every node follows; else node 0 rejects it with err."""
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
            self.sync_blocks(self.connected)
        else:
            assert res is not None and err in res, f"{msg}: expected '{err}', got {res}"
            assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"  height {height}: {'accepted' if err is None else 'rejected'}: {msg}")
        return block

    def fund(self, spk, count):
        node = self.nodes[0]
        utxos = []
        for _ in range(count):
            res = self.wallet.send_to(from_node=node, scriptPubKey=spk, amount=AMOUNT)
            utxos.append((COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, spk)))
            if len(utxos) % 20 == 0:
                self.generate(node, 1)
        self.generate(node, 1)
        return iter(utxos)

    def spend(self):
        utxo = next(self.utxos)
        tx = CTransaction()
        tx.vin = [CTxIn(utxo[0])]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, self.wallet.get_output_script())]
        return tx, [utxo[1]]

    def control(self, leaf):
        info = self.tap.leaves[leaf]
        return bytes([info.version + self.tap.negflag]) + self.tap.internal_pubkey + info.merklebranch

    def sighash(self, tx, spent, leaf, hash_type=0, key_version=KEY_VERSION):
        return TaprootSignatureHash(tx, spent, hash_type, 0, scriptpath=True, leaf_script=self.tap.leaves[leaf].script,
                                    codeseparator_pos=0xffffffff, key_version=key_version)

    def build(self, leaf, make_stack):
        tx, spent = self.spend()
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = make_stack(tx, spent) + [bytes(self.tap.leaves[leaf].script), self.control(leaf)]
        return tx

    def mempool_result(self, node, tx):
        return node.testmempoolaccept([tx.serialize().hex()])[0]

    def attempt(self, leaf, make_stack, err, msg, *, relay_error=None):
        tx = self.build(leaf, make_stack)
        if relay_error is not None:
            res = self.mempool_result(self.nodes[0], tx)
            assert not res["allowed"] and relay_error in res["reject-reason"], res
        self.block_submit([tx], err, msg)

    def budget(self, leaf, stack):
        """50 + the serialized witness of a spend of leaf with stack."""
        return 50 + len(ser_string_vector(stack + [bytes(self.tap.leaves[leaf].script), self.control(leaf)]))

    def check_deployment(self, active, height):
        for node in self.nodes[:2]:
            info = node.getdeploymentinfo()["deployments"]["hashcover"]
            assert_equal(info, {"type": "buried", "active": active, "height": HASHCOVER_HEIGHT})
            assert_equal(node.getblockcount(), height)
        # Node 2 does not know of the deployment.
        assert "hashcover" not in self.nodes[2].getdeploymentinfo()["deployments"]

    def mine_to(self, height):
        node = self.nodes[0]
        self.generate(node, height - node.getblockcount())
        assert_equal(node.getblockcount(), height)

    def run_test(self):
        node = self.nodes[0]
        # The nodes that blocks are synced to. Node 2 leaves before the activation height, as it
        # would accept the blocks that the others reject.
        self.connected = self.nodes
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 200)

        a = ShrincsKey(b"a")
        b = ShrincsKey(b"b")
        self.a = a
        sk = generate_privkey()
        xpk = compute_xonly_pubkey(sk)[0]
        unknown = bytes([0x01]) + a.pk  # 49 bytes: a key of an unknown type
        key33 = b"\x02" + bytes(32)  # a key of an unknown type in OP_CHECKSIG*, 50 weight per check
        sf_counter = 22
        sf_size = len(a.sign(bytes(32), counter=sf_counter))

        def drain(sig_size, weight):
            """A leaf that drains the budget with 50-weight OP_CHECKSIG* checks, then checks one SHRINCS
            signature of sig_size bytes charged weight, and the leaf's total charge. Without padding the
            budget falls some 250 short; two dropped witness elements of up to 252 bytes pad it."""
            n = 0
            while True:
                n += 1
                script = CScript([OP_2DROP] + [OP_2DUP, OP_CHECKSIGVERIFY] * n + [OP_CHECKSIGVERIFY, a.pk, OP_CHECKSHRINCS])
                stack = [bytes(sig_size), b"\x01", key33, b"", b"", bytes(script), bytes(33 + 32 * 6)]
                charge = 50 * (n + 1) + weight
                if charge - (50 + len(ser_string_vector(stack))) >= 250:
                    return script, charge
        mix_stateful, mix_stateful_charge = drain(sf_size, 75)
        mix_stateless, mix_stateless_charge = drain(5777, 750)
        big = bytes(range(256)) * 2 + b"\x07" * (LARGE - 512)
        biggest = b"\x09" * MAX_ELEMENT
        too_big = b"\x09" * (MAX_ELEMENT + 1)
        # Scripts with the opcode only in a branch that does not run: the element rules still apply.
        P = [OP_0, OP_IF, a.pk, OP_CHECKSHRINCS, OP_ENDIF]
        leaves = [
            ("single", CScript([a.pk, OP_CHECKSHRINCS])),
            ("verify", CScript([a.pk, OP_CHECKSHRINCSVERIFY, OP_1])),
            ("empty_ok", CScript([a.pk, OP_CHECKSHRINCS, OP_NOT])),
            ("add2", CScript([a.pk, OP_CHECKSHRINCS, b.pk, OP_CHECKSHRINCSADD, OP_2, OP_NUMEQUAL])),
            ("hybrid", CScript([xpk, OP_CHECKSIGVERIFY, a.pk, OP_CHECKSHRINCS])),
            ("unknown", CScript([unknown, OP_CHECKSHRINCS])),
            # 200 checks of a 1-byte key, two script bytes each: free, or the budget would run out.
            ("unknown_many", CScript([OP_2DUP, OP_CHECKSHRINCSVERIFY] * 199 + [OP_CHECKSHRINCS])),
            ("mix_stateful", mix_stateful),
            ("mix_stateless", mix_stateless),
            ("unknown_false", CScript([unknown, OP_CHECKSHRINCS, OP_NOT])),
            # Witness items of at most 80 bytes, so relay policy reaches the key.
            ("unknown_relay", CScript([OP_2DROP, OP_2DROP, OP_2DROP, unknown, OP_CHECKSHRINCS])),
            ("unknownadd", CScript([OP_0, unknown, OP_CHECKSHRINCSADD, OP_1, OP_NUMEQUAL])),
            ("xonly", CScript([xpk, OP_CHECKSHRINCS])),
            ("empty_key", CScript([b"", OP_CHECKSHRINCS])),
            # Moves, copies and consumption of large elements.
            ("hash", CScript(P + [OP_SHA256, hashlib.sha256(big).digest(), OP_EQUAL])),
            ("size", CScript(P + [OP_SIZE, LARGE, OP_EQUALVERIFY, OP_DROP, OP_1])),
            ("drop", CScript(P + [OP_DROP, OP_1])),
            ("nip", CScript(P + [OP_NIP])),
            ("swap", CScript(P + [OP_SWAP, OP_DROP])),
            ("alt", CScript(P + [OP_TOALTSTACK, OP_FROMALTSTACK, OP_DROP, OP_1])),
            ("rot", CScript(P + [OP_ROT, OP_DROP, OP_DROP])),
            ("2swap", CScript(P + [OP_2SWAP, OP_DROP, OP_DROP, OP_DROP])),
            ("2rot", CScript(P + [OP_2ROT, OP_DROP, OP_2DROP, OP_2DROP])),
            ("roll", CScript(P + [OP_1, OP_ROLL, OP_DROP])),
            ("dup", CScript(P + [OP_DUP, OP_EQUAL])),
            ("2dup", CScript(P + [OP_2DUP, OP_2DROP, OP_DROP])),
            ("3dup", CScript(P + [OP_3DUP, OP_2DROP, OP_2DROP, OP_DROP])),
            ("over", CScript(P + [OP_OVER, OP_2DROP])),
            ("2over", CScript(P + [OP_2OVER, OP_2DROP, OP_2DROP, OP_DROP])),
            ("pick", CScript(P + [OP_1, OP_PICK, OP_2DROP])),
            ("tuck", CScript(P + [OP_TUCK, OP_2DROP])),
            ("ifdup", CScript(P + [OP_IFDUP, OP_2DROP, OP_1])),
            # The final element, pushes, and scripts without the opcodes.
            ("final", CScript(P)),
            ("push_max", CScript(P + [biggest, OP_SIZE, MAX_ELEMENT, OP_EQUALVERIFY, OP_DROP, OP_1])),
            ("push_over", CScript(P + [too_big, OP_DROP, OP_1])),
            ("plain_drop", CScript([OP_DROP, OP_1])),
            ("plain_push", CScript([big, OP_DROP, OP_1])),
            ("success_wins", CScript(P + [CScriptOp(0xbb)])),
        ]
        self.tap = taproot_construct(compute_xonly_pubkey(generate_privkey())[0], leaves)
        # P2MR outputs with leaves of the PQC leaf version (0xc2), which HashCover does not change.
        self.p2mr = p2mr_construct([
            ("success210", CScript([OP_CHECKSHRINCS]), LEAF_VERSION_PQC),
            ("dup_large", CScript([OP_DUP, OP_EQUAL]), LEAF_VERSION_PQC),
            ("other", CScript([OP_TRUE]), LEAF_VERSION_PQC),
        ])
        p2mr_utxos = self.fund(self.p2mr.scriptPubKey, 4)
        self.utxos = self.fund(self.tap.scriptPubKey, 112)

        def sig(key, leaf, hash_type=0, **kwargs):
            key_version = kwargs.pop("key_version", KEY_VERSION)
            return lambda tx, sp: [key.sign(self.sighash(tx, sp, leaf, hash_type, key_version), **kwargs) +
                                   (bytes([hash_type]) if hash_type else b"")]

        def alter(make, fn):
            return lambda tx, sp: [fn(make(tx, sp)[0])]

        garbage = lambda tx, sp: [b"\x01"]  # noqa: E731

        self.log.info(f"Before height {HASHCOVER_HEIGHT}: the opcodes are OP_SUCCESSx")
        self.check_deployment(False, node.getblockcount())
        self.attempt("single", garbage, None, "OP_SUCCESS210 with a garbage signature", relay_error=NONSTD_OP_SUCCESS)
        self.attempt("dup", lambda tx, sp: [big], None, "OP_SUCCESS210 in an unexecuted branch")
        self.attempt("final", lambda tx, sp: [big], None, "large element left as the result")

        self.log.info(f"Block {HASHCOVER_HEIGHT - 1}, the last one without HashCover")
        self.mine_to(HASHCOVER_HEIGHT - 2)
        self.check_deployment(False, HASHCOVER_HEIGHT - 2)
        valid_early = self.build("single", sig(a, "single"))
        relay_probe = self.build("unknown_relay", lambda tx, sp: [b"\x01" * 80] + [b"\x02" * 80] * 6)
        garbage_late = self.build("single", garbage)
        # The next block is HASHCOVER_HEIGHT - 1: the mempools keep the old rules and refuse the
        # opcodes as OP_SUCCESSx. (A SHRINCS signature passes the witness size policy: a tapscript
        # with OP_CHECKSHRINCS* may have items of MAX_STANDARD_CHECKSHRINCS_STACK_ITEM_SIZE bytes.)
        for n in self.nodes:
            for tx in (valid_early, relay_probe, garbage_late):
                res = self.mempool_result(n, tx)
                assert not res["allowed"] and NONSTD_OP_SUCCESS in res["reject-reason"], (n.index, res)
        self.block_submit([self.build("single", garbage), self.build("final", lambda tx, sp: [big])], None,
                          "spends that only the old rules allow")
        assert_equal(node.getblockcount(), HASHCOVER_HEIGHT - 1)
        self.check_deployment(True, HASHCOVER_HEIGHT - 1)
        self.disconnect_nodes(1, 2)
        self.connected = self.nodes[:2]

        self.log.info(f"Tip {HASHCOVER_HEIGHT - 1}: the mempools take the rules of block {HASHCOVER_HEIGHT}")
        res = self.mempool_result(node, relay_probe)
        assert not res["allowed"] and ERR_UPGRADABLE in res["reject-reason"], res
        res = self.mempool_result(node, garbage_late)
        assert not res["allowed"] and ERR_SIG_SIZE in res["reject-reason"], res
        # SHRINCSnet relays SHRINCS signatures: the default-policy node 0 takes a valid spend too.
        res = self.mempool_result(node, valid_early)
        assert res["allowed"], res
        # Node 2 keeps the old rules.
        res = self.mempool_result(self.nodes[2], relay_probe)
        assert not res["allowed"] and NONSTD_OP_SUCCESS in res["reject-reason"], res
        self.nodes[1].sendrawtransaction(valid_early.serialize().hex())
        res = self.mempool_result(self.nodes[1], garbage_late)
        assert not res["allowed"] and ERR_SIG_SIZE in res["reject-reason"], res

        self.log.info(f"Block {HASHCOVER_HEIGHT}: HashCover is active")
        self.block_submit([garbage_late], ERR_SIG_SIZE, "the garbage signature is now invalid")
        self.block_submit([self.build("drop", lambda tx, sp: [too_big])], ERR_PUSH_SIZE, "so is a 6001-byte witness element")
        block_1850 = self.generate(self.nodes[1], 1, sync_fun=lambda: self.sync_blocks(self.connected))[0]
        assert valid_early.txid_hex in self.nodes[0].getblock(block_1850)["tx"]
        assert_equal(node.getblockcount(), HASHCOVER_HEIGHT)
        self.check_deployment(True, HASHCOVER_HEIGHT)

        self.log.info("OP_CHECKSHRINCS")
        self.attempt("single", sig(a, "single"), None, "stateful signature, SIGHASH_DEFAULT")
        self.attempt("single", sig(a, "single", SIGHASH_ALL), None, "explicit SIGHASH_ALL (S + 1 bytes)")
        self.attempt("single", sig(a, "single", SIGHASH_SINGLE), None, "explicit SIGHASH_SINGLE")
        self.attempt("single", alter(sig(a, "single"), lambda s: s + b"\x00"), ERR_HASHTYPE, "explicit hash type 0x00")
        self.attempt("single", alter(sig(a, "single"), lambda s: s + b"\x04"), ERR_HASHTYPE, "explicit hash type 0x04")
        self.attempt("single", alter(sig(a, "single"), lambda s: s + b"\x01\x01"), ERR_SIG_SIZE, "S + 2 bytes")
        self.attempt("single", alter(sig(a, "single"), lambda s: s[:-1]), ERR_SIG_SIZE, "S - 1 bytes")
        self.attempt("single", sig(a, "single", counter=20), None, "stateful signature at depth 21 (3-byte leaf index)")
        self.attempt("single", sig(a, "single", stateless=True), None, "stateless signature (5777 bytes)")
        self.attempt("single", sig(a, "single", SIGHASH_ALL, stateless=True), None, "stateless signature, explicit SIGHASH_ALL")
        self.attempt("single", alter(sig(a, "single"), lambda s: s[:100] + bytes([s[100] ^ 1]) + s[101:]), ERR_SIG, "altered byte")
        self.attempt("single", sig(a, "single", key_version=0), ERR_SIG, "signature over key_version 0")
        self.attempt("single", sig(a, "single", ctx=b""), ERR_SIG, "signature with an empty context")
        self.attempt("single", sig(b, "single"), ERR_SIG, "signature by another key")
        self.attempt("empty_ok", lambda tx, sp: [b""], None, "empty signature: false, no weight")

        self.log.info("Keys of other sizes: as in OP_CHECKSIG*")
        self.attempt("unknown", lambda tx, sp: [b"\x01" * LARGE], None, "49-byte key, an unknown type: any signature passes")
        self.attempt("unknown_relay", lambda tx, sp: [b"\x01" * 80] + [b"\x02" * 80] * 6, None,
                     "49-byte key, an unknown type: relay rejects it", relay_error=ERR_UPGRADABLE)
        self.attempt("unknown_false", lambda tx, sp: [b""], None, "49-byte key, empty signature: false")
        self.attempt("unknownadd", lambda tx, sp: [b"\x01" * LARGE], None, "49-byte key, OP_CHECKSHRINCSADD: adds 1")
        self.attempt("xonly", lambda tx, sp: [b"\x01" * LARGE], None, "32-byte key, an unknown type here: any signature passes")
        self.attempt("empty_key", lambda tx, sp: [b""], ERR_EMPTY_PUBKEY, "empty key, empty signature: fails")
        self.attempt("empty_key", lambda tx, sp: [b"\x01" * LARGE], ERR_EMPTY_PUBKEY, "empty key, signature: fails")

        self.log.info("Validation weight: 75 or 750 on 48-byte keys, by indicator; none on other keys")
        self.attempt("unknown_many", lambda tx, sp: [b"\xff", b"\x01"], None, "200 checks of a 1-byte key: no weight")
        self.attempt("single", lambda tx, sp: [b"\x01" * 100], ERR_SIG_SIZE, "stateful indicator: charged 75, then verified")
        self.attempt("single", lambda tx, sp: [b"\xff" * 100], ERR_WEIGHT, "stateless indicator: charged 750 before verification")

        def pads(leaf, head, charge):
            """Two dropped witness elements that bring the budget of a spend of leaf to exactly charge."""
            for total in range(505):
                pad = [b"\x03" * min(total, 252), b"\x03" * (total - min(total, 252))]
                if self.budget(leaf, head + pad) == charge:
                    assert total > 0
                    short = [pad[0], pad[1][:-1]] if pad[1] else [pad[0][:-1], b""]
                    assert_equal(self.budget(leaf, head + short), charge - 1)
                    return pad, short
            raise AssertionError(f"{leaf}: no padding reaches {charge}")

        for leaf, charge, kwargs, size in [("mix_stateful", mix_stateful_charge, {"counter": sf_counter}, sf_size),
                                           ("mix_stateless", mix_stateless_charge, {"stateless": True}, 5777)]:
            exact, short = pads(leaf, [bytes(size), b"\x01", key33], charge)
            for pad, err, what in [(exact, None, f"budget of exactly {charge} suffices"), (short, ERR_WEIGHT, f"budget of {charge - 1} does not")]:
                def stack(tx, sp, leaf=leaf, kwargs=kwargs, size=size, pad=pad):
                    shrincs_sig = a.sign(self.sighash(tx, sp, leaf), **kwargs)
                    assert_equal(len(shrincs_sig), size)
                    return [shrincs_sig, b"\x01", key33] + pad
                self.attempt(leaf, stack, err, f"OP_CHECKSIG* checks then one SHRINCS check: {what}")

        self.log.info("OP_CHECKSHRINCSVERIFY and OP_CHECKSHRINCSADD")
        self.attempt("verify", sig(a, "verify"), None, "OP_CHECKSHRINCSVERIFY, valid signature")
        self.attempt("verify", lambda tx, sp: [b""], ERR_VERIFY, "OP_CHECKSHRINCSVERIFY, empty signature")

        def add2(sig_a, sig_b):
            return lambda tx, sp: [sig_b(tx, sp)[0], sig_a(tx, sp)[0]]
        empty = lambda tx, sp: [b""]  # noqa: E731
        self.attempt("add2", add2(sig(a, "add2"), sig(b, "add2")), None, "2-of-2")
        self.attempt("add2", add2(sig(a, "add2"), empty), ERR_EVAL_FALSE, "empty signature adds 0")
        self.attempt("add2", add2(sig(a, "add2"), lambda tx, sp: [bytes([254]) + b"\x01" * 547]), ERR_SIG,
                     "invalid second signature of the right length")

        def hybrid(tx, sp):
            return [a.sign(self.sighash(tx, sp, "hybrid")), sign_schnorr(sk, self.sighash(tx, sp, "hybrid", key_version=0), bytes(32))]
        self.attempt("hybrid", hybrid, None, "secp256k1 and SHRINCS in one script")

        self.log.info("Large elements: moves, copies and consumption")
        for leaf, stack in (("hash", [big]), ("size", [big]), ("drop", [big]), ("nip", [big, b"\x01"]),
                            ("swap", [big, b"\x01"]), ("alt", [big]), ("rot", [big, b"\x01", b"\x01"]),
                            ("2swap", [big, b"\x01", b"\x01", b"\x01"]), ("2rot", [big] + [b"\x01"] * 5),
                            ("roll", [big, b"\x01"]), ("dup", [big]), ("2dup", [big, b"\x01"]),
                            ("3dup", [big, b"\x01", b"\x01"]), ("over", [big, b"\x01"]),
                            ("2over", [big, b"\x01", b"\x01", b"\x01"]), ("pick", [big, b"\x01"]),
                            ("tuck", [b"\x01", big]), ("ifdup", [big])):
            self.attempt(leaf, lambda tx, sp: stack, None, f"{leaf} with a {LARGE}-byte element")

        self.log.info("Large elements: the final element, the 6000-byte limit, and scripts without the opcodes")
        self.attempt("final", lambda tx, sp: [big], None, "large element left as the result")
        self.attempt("dup", lambda tx, sp: [biggest], None, f"dup of a {MAX_ELEMENT}-byte element")
        self.attempt("drop", lambda tx, sp: [biggest], None, f"a {MAX_ELEMENT}-byte witness element")
        self.attempt("drop", lambda tx, sp: [too_big], ERR_PUSH_SIZE, f"a {MAX_ELEMENT + 1}-byte witness element")
        self.attempt("push_max", lambda tx, sp: [], None, f"a {MAX_ELEMENT}-byte push")
        self.attempt("push_over", lambda tx, sp: [], ERR_PUSH_SIZE, f"a {MAX_ELEMENT + 1}-byte push")
        self.attempt("plain_drop", lambda tx, sp: [big], ERR_PUSH_SIZE, "no OP_CHECKSHRINCS*: the 520-byte limit stays")
        self.attempt("plain_push", lambda tx, sp: [], ERR_PUSH_SIZE, "no OP_CHECKSHRINCS*: the 520-byte push limit stays")
        self.attempt("success_wins", lambda tx, sp: [big, big], None, "an undefined OP_SUCCESSx still succeeds")

        self.log.info("Relay (a SHRINCSnet policy): items of up to 5778 bytes in a tapscript with OP_CHECKSHRINCS*")
        stateless = self.build("single", sig(a, "single", SIGHASH_ALL, stateless=True))
        assert_equal(len(stateless.wit.vtxinwit[0].scriptWitness.stack[0]), 5778)
        txid = node.sendrawtransaction(stateless.serialize().hex())
        self.sync_mempools(self.connected)
        block = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.connected))[0]
        assert txid in node.getblock(block)["tx"]
        self.log.info("  a stateless SHRINCS signature with its hash type (5778 bytes) relays and is mined")
        res = self.mempool_result(node, self.build("drop", lambda tx, sp: [b"\x01" * 5778]))
        assert res["allowed"], res
        res = self.mempool_result(node, self.build("drop", lambda tx, sp: [b"\x01" * 5779]))
        assert not res["allowed"] and NONSTD_WITNESS in res["reject-reason"], res
        self.log.info("  a 5778-byte item is standard there, a 5779-byte one is not")
        res = self.mempool_result(node, self.build("plain_drop", lambda tx, sp: [b"\x01" * 81]))
        assert not res["allowed"] and NONSTD_WITNESS in res["reject-reason"], res
        self.log.info("  without OP_CHECKSHRINCS*, the 80-byte limit of tapscript stays")

        self.log.info("P2MR's PQC leaf version (0xc2) is not tapscript: HashCover does not change it")

        def p2mr_spend(leaf, stack):
            outpoint, txout = next(p2mr_utxos)
            tx = CTransaction()
            tx.vin = [CTxIn(outpoint)]
            tx.vout = [CTxOut(txout.nValue - FEE, self.wallet.get_output_script())]
            tx.wit.vtxinwit = [CTxInWitness()]
            info = self.p2mr.leaves[leaf]
            tx.wit.vtxinwit[0].scriptWitness.stack = stack + [bytes(info.script), p2mr_control_block(info)]
            return tx
        self.block_submit([p2mr_spend("success210", [b"\x01"])], None, "0xd2 is still OP_SUCCESS210 in leaf version 0xc2")
        self.block_submit([p2mr_spend("dup_large", [big])], None, "a 600-byte element may still be copied in leaf version 0xc2")

        self.log.info(f"Reorganization across height {HASHCOVER_HEIGHT}")
        tip = node.getbestblockhash()
        tip_height = node.getblockcount()
        for n in self.connected:
            n.invalidateblock(block_1850)
            assert_equal(n.getblockcount(), HASHCOVER_HEIGHT - 1)
        # The tip is HASHCOVER_HEIGHT - 1 again: the next block must still follow HashCover.
        self.check_deployment(True, HASHCOVER_HEIGHT - 1)
        self.block_submit([self.build("single", garbage)], ERR_SIG_SIZE, "a garbage signature, after the reorganization")
        for n in self.connected:
            n.reconsiderblock(block_1850)
        self.sync_blocks(self.connected)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getblockcount(), tip_height)

        self.log.info("Reindex: every block, before and after the activation, is valid again")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-reindex"])
        self.connect_nodes(0, 1)
        self.wait_until(lambda: node.getbestblockhash() == tip)
        self.check_deployment(True, tip_height)

        self.log.info("A node with HashCover inactive accepts a block that breaks it, then follows the longer chain")
        old = self.nodes[2]
        assert_equal(old.getblockcount(), HASHCOVER_HEIGHT - 1)
        old_tip = old.getbestblockhash()
        block = create_block(int(old_tip, 16), create_coinbase(HASHCOVER_HEIGHT), ntime=old.getblock(old_tip)["time"] + 1,
                             txlist=[self.build("single", garbage)])
        add_witness_commitment(block)
        block.solve()
        assert_equal(old.submitblock(block.serialize().hex()), None)
        assert_equal(old.getbestblockhash(), block.hash_hex)
        self.connect_nodes(1, 2)
        self.sync_blocks()
        assert_equal(old.getbestblockhash(), tip)
        assert_equal(old.getblock(block.hash_hex, 1)["confirmations"], -1)

        # It keeps the opcodes as OP_SUCCESSx: discouraged in its mempool, not invalid.
        assert_raises_rpc_error(-26, NONSTD_OP_SUCCESS, self.nodes[2].sendrawtransaction, self.build("single", garbage).serialize().hex())


if __name__ == '__main__':
    HashCoverTest(__file__).main()
