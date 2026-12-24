#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the PSBT and raw transaction signing RPCs on Taproot spends with a P-521 tapscript key.

These RPCs check a finished input with the script rules of a relayed transaction. A leaf with a
packed P-521 key is checked by the P-521 rules there too, as in the mempool once they are active.
"""

from decimal import Decimal

from test_framework.crypto import p521_tapscript
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxInWitness,
    CTxOut,
    ser_string_vector,
    tx_from_hex,
)
from test_framework.psbt import (
    PSBT,
    PSBT_IN_FINAL_SCRIPTWITNESS,
)
from test_framework.script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    OP_CHECKSIG,
    TaprootSignatureHash,
    taproot_construct,
)
from test_framework.script_util import key_to_p2wpkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet
from test_framework.wallet_util import generate_keypair

P521_HEIGHT = 110
P521_KEY_VERSION = 4
AMOUNT = 100_000
FEE = 10_000
ERR_RESERVED = "Public key version reserved for soft-fork upgrades"


class SigningP521Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [[f"-testactivationheight=p521@{P521_HEIGHT}"]]

    def fund(self, script_pubkey):
        sent = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=script_pubkey, amount=AMOUNT)
        return COutPoint(int(sent["txid"], 16), sent["sent_vout"]), CTxOut(AMOUNT, script_pubkey)

    def sign_p521(self, tx, spent, index):
        """Fill the witness of a script path spend of the P-521 leaf."""
        leaf = self.taproot.leaves["p521"]
        msg = TaprootSignatureHash(tx, spent, 0, index, scriptpath=True, leaf_script=leaf.script,
                                   leaf_ver=LEAF_VERSION_TAPSCRIPT, codeseparator_pos=0xffffffff, key_version=P521_KEY_VERSION)
        control = bytes([LEAF_VERSION_TAPSCRIPT + self.taproot.negflag]) + self.taproot.internal_pubkey + leaf.merklebranch
        tx.wit.vtxinwit[index].scriptWitness.stack = [p521_tapscript.sign(msg, self.p521_seckey), leaf.script, control]

    def spend_args(self, outpoints):
        """Inputs and outputs for createrawtransaction and createpsbt, which then build the same transaction."""
        inputs = [{"txid": o.hash.to_bytes(32, "big").hex(), "vout": o.n} for o in outpoints]
        return inputs, [{self.wallet.get_address(): Decimal(len(outpoints) * AMOUNT - FEE) / COIN}]

    def unsigned(self, outpoints):
        tx = tx_from_hex(self.nodes[0].createrawtransaction(*self.spend_args(outpoints)))
        tx.wit.vtxinwit = [CTxInWitness() for _ in outpoints]
        return tx

    def psbt_of(self, tx):
        """A PSBT of the transaction with the UTXO and the final witness of its only input."""
        node = self.nodes[0]
        psbt = PSBT.from_base64(node.utxoupdatepsbt(node.createpsbt(*self.spend_args([tx.vin[0].prevout]))))
        psbt.i[0].map[PSBT_IN_FINAL_SCRIPTWITNESS] = ser_string_vector(tx.wit.vtxinwit[0].scriptWitness.stack)
        return psbt.to_base64()

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, P521_HEIGHT)
        assert node.getdeploymentinfo()["deployments"]["p521"]["active"]

        self.p521_seckey = (7).to_bytes(66, "big")
        internal = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
        self.taproot = taproot_construct(internal, [("p521", CScript([p521_tapscript.pubkey_gen(self.p521_seckey), OP_CHECKSIG]))])

        self.log.info("A Taproot spend with a P-521 key is standard once the deployment is active")
        outpoint, spent = self.fund(self.taproot.scriptPubKey)
        self.generate(node, 1)
        tx = self.unsigned([outpoint])
        self.sign_p521(tx, [spent], 0)
        assert node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"]

        self.log.info("finalizepsbt and analyzepsbt accept the finished input")
        psbt = self.psbt_of(tx)
        analysis = node.analyzepsbt(psbt)
        assert_equal(analysis["inputs"][0]["is_final"], True)
        assert_equal(analysis["next"], "extractor")
        final = node.finalizepsbt(psbt)
        assert_equal(final["complete"], True)
        assert_equal(final["hex"], tx.serialize().hex())

        self.log.info("A wrong P-521 signature is not a finished input")
        bad = CTransaction(tx)
        sig = bad.wit.vtxinwit[0].scriptWitness.stack[0]
        bad.wit.vtxinwit[0].scriptWitness.stack[0] = sig[:-1] + bytes([sig[-1] ^ 1])
        assert not node.testmempoolaccept([bad.serialize().hex()])[0]["allowed"]
        bad_psbt = self.psbt_of(bad)
        assert_equal(node.analyzepsbt(bad_psbt)["inputs"][0]["is_final"], False)
        assert_equal(node.finalizepsbt(bad_psbt)["complete"], False)

        self.log.info("signrawtransactionwithkey keeps the signed P-521 input and signs the other input")
        privkey, pubkey = generate_keypair(wif=True)
        key_outpoint, key_spent = self.fund(key_to_p2wpkh_script(pubkey))
        self.generate(node, 1)
        mixed = self.unsigned([outpoint, key_outpoint])
        self.sign_p521(mixed, [spent, key_spent], 0)
        prevtxs = [{"txid": o.hash.to_bytes(32, "big").hex(), "vout": o.n, "scriptPubKey": s.scriptPubKey.hex(), "amount": s.nValue / COIN}
                   for o, s in ((outpoint, spent), (key_outpoint, key_spent))]
        signed = node.signrawtransactionwithkey(mixed.serialize().hex(), [privkey], prevtxs)
        assert ERR_RESERVED not in str(signed.get("errors", [])), signed
        assert_equal(signed["complete"], True)
        assert node.testmempoolaccept([signed["hex"]])[0]["allowed"]

        self.log.info("With a wrong P-521 signature the transaction stays incomplete")
        stack = mixed.wit.vtxinwit[0].scriptWitness.stack
        stack[0] = stack[0][:-1] + bytes([stack[0][-1] ^ 1])
        signed = node.signrawtransactionwithkey(mixed.serialize().hex(), [privkey], prevtxs)
        assert_equal(signed["complete"], False)
        assert_equal(signed["errors"][0]["error"], "Invalid P-521 signature")


if __name__ == '__main__':
    SigningP521Test(__file__).main()
