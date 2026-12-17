#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a node refuses to start when its P2MR activation height or Tripwire
key no longer matches the one its chainstate was built with.

The Tripwire marker in the UTXO set is written only while P2MR is active, so it
depends on both settings. Node 0 is the reference. Node 1 runs without P2MR
through the trip, then has the activation height added (FND-030107). Node 2 has
its activation height raised past the tip after the trip (FND-041577). Node 3
uses the default Tripwire key, which nobody can trip, so its height can change.
"""
from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.crypto import p521
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.p2mr import (
    p2mr_control_block,
    p2mr_sighash,
    p2mr_tripwire_script,
    sign_ecc,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

ACTIVATION_HEIGHT = 120
AMOUNT = 100_000
FEE = 20_000
# A descriptor that anyone can spend, for the coinbase of blocks made with generateblock.
ANYONE = "raw(51)"

ERR_ECC_DISABLED = "The ECC leaf version of P2MR is disabled"
ERR_REINDEX = r"The P2MR activation height or Tripwire key differs from the one the blocks were validated with\. Please restart with -reindex\."


def p2mr_arg(height):
    return f"-testactivationheight=p2mr@{height}"


class P2MRTripwireConfigTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 4
        self.setup_clean_chain = True
        self.tripwire_seckey, self.tripwire_pubkey = p521.generate_key(b"tripwire")
        self.key_arg = f"-testp2mrtripwirekey={self.tripwire_pubkey.hex()}"
        self.extra_args = [
            [p2mr_arg(ACTIVATION_HEIGHT), self.key_arg],
            [self.key_arg],
            [p2mr_arg(ACTIVATION_HEIGHT), self.key_arg],
            [],
        ]

    def tripwire_spend(self, outpoint, spent):
        """A spend of a Tripwire output, signed with the Tripwire key."""
        _, leaf = p2mr_tripwire_script(self.tripwire_pubkey)
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint, nSequence=0xfffffffd)]
        tx.vout = [CTxOut(AMOUNT - FEE, self.wallet.get_output_script())]
        sig = sign_ecc(self.tripwire_seckey, p2mr_sighash(tx, [spent], 0, 0, leaf))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, bytes(leaf.script), p2mr_control_block(leaf)]
        return tx

    def reindex(self, i, extra_args, tip):
        self.start_node(i, extra_args=extra_args + ["-reindex"])
        self.wait_until(lambda: self.nodes[i].getbestblockhash() == tip)

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 10)
        self.generate(node, 100)

        self.log.info("Before any block at either height is validated, the height can change without a reindex")
        self.restart_node(2, extra_args=[p2mr_arg(ACTIVATION_HEIGHT + 50), self.key_arg])
        self.restart_node(2, extra_args=self.extra_args[2])
        self.connect_nodes(1, 2)
        self.connect_nodes(2, 3)

        self.generate(node, ACTIVATION_HEIGHT - node.getblockcount())
        assert_equal(node.getp2mrtripwireinfo()["active"], True)
        assert_equal(self.nodes[1].getp2mrtripwireinfo()["active"], False)

        self.log.info("Trip the Tripwire: node 1 and node 3 do not enforce P2MR and follow the chain")
        script, _ = p2mr_tripwire_script(self.tripwire_pubkey)
        funding = self.wallet.create_self_transfer(fee_rate=0)["tx"]
        funding.vout[0].nValue -= 2 * AMOUNT + FEE
        funding.vout += [CTxOut(AMOUNT, script), CTxOut(AMOUNT, script)]
        self.wallet.sendrawtransaction(from_node=node, tx_hex=funding.serialize().hex())
        self.generate(node, 1)
        trip = self.tripwire_spend(COutPoint(funding.txid_int, 1), funding.vout[1])
        later = self.tripwire_spend(COutPoint(funding.txid_int, 2), funding.vout[2])
        self.generateblock(node, ANYONE, [trip.serialize().hex()])
        trip_height = node.getblockcount()
        self.generate(node, 5)
        tip, tip_height = node.getbestblockhash(), node.getblockcount()
        for n in (node, self.nodes[2]):
            assert_equal(n.getp2mrtripwireinfo()["tripped"], True)
            assert_equal(n.getp2mrtripwireinfo()["height"], trip_height)
        for n in (self.nodes[1], self.nodes[3]):
            assert_equal(n.getp2mrtripwireinfo()["tripped"], False)
        assert_raises_rpc_error(-26, ERR_ECC_DISABLED, node.sendrawtransaction, later.serialize().hex())

        self.log.info("Adding a P2MR activation height at or below the tip needs a reindex (FND-030107)")
        added = [p2mr_arg(ACTIVATION_HEIGHT), self.key_arg]
        self.stop_node(1)
        self.nodes[1].assert_start_raises_init_error(added, ERR_REINDEX, match=ErrorMatch.PARTIAL_REGEX)
        self.reindex(1, added, tip)
        assert_equal(self.nodes[1].getp2mrtripwireinfo()["tripped"], True)
        assert_equal(self.nodes[1].getp2mrtripwireinfo()["height"], trip_height)
        assert_raises_rpc_error(-26, ERR_ECC_DISABLED, self.nodes[1].sendrawtransaction, later.serialize().hex())
        self.log.info("Once rebuilt, a restart with the same settings works")
        self.restart_node(1, extra_args=added)
        assert_equal(self.nodes[1].getp2mrtripwireinfo()["tripped"], True)

        self.log.info("Raising the P2MR activation height past the trip needs a reindex (FND-041577)")
        raised = [p2mr_arg(tip_height + 10), self.key_arg]
        self.stop_node(2)
        self.nodes[2].assert_start_raises_init_error(raised, ERR_REINDEX, match=ErrorMatch.PARTIAL_REGEX)
        self.reindex(2, raised, tip)
        assert_equal(self.nodes[2].getp2mrtripwireinfo()["tripped"], False)

        self.log.info("A block found invalid at the lower height counts, though the tip is below it")
        bad = create_block(int(tip, 16), create_coinbase(tip_height + 1, nValue=51), ntime=self.nodes[2].getblock(tip)["time"] + 1)
        bad.solve()
        assert_equal(self.nodes[2].submitblock(bad.serialize().hex()), "bad-cb-amount")
        self.stop_node(2)
        self.nodes[2].assert_start_raises_init_error([p2mr_arg(tip_height + 1), self.key_arg], ERR_REINDEX, match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(2, extra_args=raised)
        assert_equal(self.nodes[2].getbestblockhash(), tip)

        self.log.info("Changing the Tripwire key once P2MR is active needs a reindex")
        _, other_pubkey = p521.generate_key(b"other")
        self.stop_node(0)
        other_key = [p2mr_arg(ACTIVATION_HEIGHT), f"-testp2mrtripwirekey={other_pubkey.hex()}"]
        node.assert_start_raises_init_error(other_key, ERR_REINDEX, match=ErrorMatch.PARTIAL_REGEX)
        self.log.info("-reindex-chainstate keeps the block index, which records the settings: not enough")
        node.assert_start_raises_init_error(other_key + ["-reindex-chainstate"], ERR_REINDEX, match=ErrorMatch.PARTIAL_REGEX)
        self.log.info("A restart with the same settings works, and rebuilds the chainstate that -reindex-chainstate wiped")
        self.start_node(0)
        self.wait_until(lambda: node.getbestblockhash() == tip)
        assert_equal(node.getp2mrtripwireinfo()["height"], trip_height)

        self.log.info("With the default Tripwire key, which nobody can trip, the height can change freely")
        self.restart_node(3, extra_args=[p2mr_arg(ACTIVATION_HEIGHT)])
        assert_equal(self.nodes[3].getp2mrtripwireinfo()["active"], True)
        self.restart_node(3, extra_args=[])
        assert_equal(self.nodes[3].getp2mrtripwireinfo()["active"], False)
        self.log.info("Moving from the default key to one that can trip the Tripwire needs a reindex")
        self.stop_node(3)
        self.nodes[3].assert_start_raises_init_error([p2mr_arg(ACTIVATION_HEIGHT), self.key_arg], ERR_REINDEX, match=ErrorMatch.PARTIAL_REGEX)
        self.reindex(3, [p2mr_arg(ACTIVATION_HEIGHT), self.key_arg], tip)
        assert_equal(self.nodes[3].getp2mrtripwireinfo()["height"], trip_height)


if __name__ == '__main__':
    P2MRTripwireConfigTest(__file__).main()
