#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test mempool.dat and reorgs across the hashstone activation height.

mempool_hashstone_activation.py covers what enters the mempool at each height.
This test covers transactions that are already in it:

- mempool.dat is loaded through the same checks as relay, against the
  activation height the node was restarted with. With default policy, spends
  of P2MR outputs and of leaves of version 0xc2 are dropped if hashstone is no
  longer active for the next block. A node that accepts non-standard
  transactions keeps the valid ones.
- A node that accepts non-standard transactions never loads a spend that the
  activation makes invalid, so it can build a block template at height H.
- A reorg to below H - 1 does not evict valid spends, and they can be mined
  there. Loading the same mempool at that tip drops them.
"""

import time

from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    LEAF_VERSION_TAPSCRIPT_C2,
    OP_1,
    OP_2,
    OP_FALSE,
    taproot_construct,
    taproot_tree_helper,
)
from test_framework.key import compute_xonly_pubkey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 10_000
NEVER_SOON = 100_000

# name: (output type, leaf version, script, whether a spend is valid once hashstone is active)
CASES = {
    "p2mr_c0_true": ("p2mr", LEAF_VERSION_TAPSCRIPT, CScript([OP_1]), True),
    "p2mr_c2_true": ("p2mr", LEAF_VERSION_TAPSCRIPT_C2, CScript([OP_1]), True),
    "p2tr_c2_true": ("p2tr", LEAF_VERSION_TAPSCRIPT_C2, CScript([OP_1]), True),
    "p2mr_c0_false": ("p2mr", LEAF_VERSION_TAPSCRIPT, CScript([OP_FALSE]), False),
    "p2mr_c2_false": ("p2mr", LEAF_VERSION_TAPSCRIPT_C2, CScript([OP_FALSE]), False),
    "p2tr_c2_false": ("p2tr", LEAF_VERSION_TAPSCRIPT_C2, CScript([OP_FALSE]), False),
}
VALID = [name for name, case in CASES.items() if case[3]]


class MempoolHashstonePersistTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def restart(self, height, *, nonstandard):
        args = [f"-testactivationheight=hashstone@{height}", f"-acceptnonstdtxn={int(nonstandard)}"]
        self.restart_node(0, extra_args=args)
        self.wait_until(lambda: self.nodes[0].getmempoolinfo()["loaded"])
        return self.nodes[0].getdeploymentinfo()["deployments"]["hashstone"]["active"]

    def fund(self):
        """One confirmed output for each case."""
        utxos = {}
        for name, (output, _, _, _) in CASES.items():
            sent = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=self.spk[output], amount=AMOUNT)
            utxos[name] = COutPoint(int(sent["txid"], 16), sent["sent_vout"])
        self.generate(self.nodes[0], 1)
        return utxos

    def spend(self, utxos, name):
        output, version, script, _ = CASES[name]
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(utxos[name])]
        tx.vout = [CTxOut(AMOUNT - FEE, self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(script), self.control[name]]
        return tx.serialize().hex()

    def send(self, utxos, names):
        return {self.nodes[0].sendrawtransaction(self.spend(utxos, name)): name for name in names}

    def in_mempool(self, sent):
        """The names of all transactions in the mempool. One that is not in sent shows as its txid."""
        return sorted(sent.get(txid, txid) for txid in self.nodes[0].getrawmempool())

    def write_mempool_dat(self, txs):
        """Write a mempool.dat with txs, in version 1 of the format, which is not obfuscated."""
        with open(self.nodes[0].chain_path / "mempool.dat", "wb") as f:
            f.write((1).to_bytes(8, "little") + len(txs).to_bytes(8, "little"))
            for tx in txs:
                f.write(bytes.fromhex(tx) + int(time.time()).to_bytes(8, "little") + bytes(8))  # entry time, fee delta
            f.write(bytes(2))  # no other fee deltas, and no unbroadcast transactions

    def make_outputs(self):
        scripts = {o: [(n, c[2], c[1]) for n, c in CASES.items() if c[0] == o] for o in ("p2mr", "p2tr")}
        leaves, root = taproot_tree_helper(scripts["p2mr"])
        self.control = {name: bytes([version | 1]) + branch for name, version, _, branch, _ in leaves}
        internal = compute_xonly_pubkey((1).to_bytes(32, "big"))[0]
        tap = taproot_construct(internal, scripts["p2tr"])
        for name, leaf in tap.leaves.items():
            self.control[name] = bytes([leaf.version | tap.negflag]) + internal + leaf.merklebranch
        self.spk = {"p2mr": CScript([OP_2, root]), "p2tr": tap.scriptPubKey}

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 110)
        self.make_outputs()

        self.log.info("Valid spends survive a restart while hashstone stays active")
        utxos = self.fund()
        sent = self.send(utxos, VALID)
        assert self.restart(1, nonstandard=False)
        assert_equal(self.in_mempool(sent), sorted(VALID))

        self.log.info("A node that accepts non-standard transactions keeps them with a higher activation height")
        assert not self.restart(NEVER_SOON, nonstandard=True)
        assert_equal(self.in_mempool(sent), sorted(VALID))

        self.log.info("With default policy they are dropped when hashstone is not active for the next block")
        tip = node.getblockcount()
        assert not self.restart(tip + 2, nonstandard=False)
        assert_equal(self.in_mempool(sent), [])

        self.log.info("At a tip of H - 1 they are accepted again, and survive a restart")
        assert self.restart(tip + 1, nonstandard=False)
        self.send(utxos, VALID)
        assert self.restart(tip + 1, nonstandard=False)
        assert_equal(self.in_mempool(sent), sorted(VALID))
        block = node.getblock(self.generate(node, 1)[0])
        assert set(sent) <= set(block["tx"])
        assert_equal(node.getrawmempool(), [])

        self.log.info("Before activation, a node that accepts non-standard transactions refuses spends that activation makes invalid")
        utxos = self.fund()
        height = node.getblockcount() + 2
        assert not self.restart(height, nonstandard=True)
        for name, (_, _, _, valid) in CASES.items():
            res = node.testmempoolaccept([self.spend(utxos, name)])[0]
            assert_equal((name, res["allowed"]), (name, valid))
        sent = self.send(utxos, VALID)
        assert not self.restart(height, nonstandard=True)
        assert_equal(self.in_mempool(sent), sorted(VALID))

        self.log.info("It also refuses them when it loads a mempool.dat that contains them")
        self.stop_node(0)
        self.write_mempool_dat([self.spend(utxos, name) for name in CASES])
        with node.assert_debug_log(["Imported mempool transactions from file: 3 succeeded, 3 failed, 0 expired, 0 already there"]):
            assert not self.restart(height, nonstandard=True)
        assert_equal(self.in_mempool(sent), sorted(VALID))

        self.log.info("The mempool that crosses the activation gives a valid template for block H")
        self.generateblock(node, output=self.wallet.get_address(), transactions=[])
        assert_equal(node.getblockcount(), height - 1)
        assert_equal(self.in_mempool(sent), sorted(VALID))
        block = node.getblock(self.generate(node, 1)[0])
        assert_equal(block["height"], height)
        assert set(sent) <= set(block["tx"])

        self.log.info("A reorg to H - 2 keeps valid spends that entered at H - 1, and they can be mined there")
        utxos = self.fund()
        height = node.getblockcount() + 1
        assert self.restart(height, nonstandard=False)
        sent = self.send(utxos, VALID)
        # Mine three empty blocks, restart with H at the last of them, and disconnect the last two.
        blocks = [self.generateblock(node, output=self.wallet.get_address(), transactions=[])["hash"] for _ in range(3)]
        height = node.getblockcount()
        assert self.restart(height, nonstandard=False)
        assert_equal(self.in_mempool(sent), sorted(VALID))
        node.invalidateblock(blocks[1])
        assert_equal(node.getblockcount(), height - 2)
        assert not node.getdeploymentinfo()["deployments"]["hashstone"]["active"]
        # A reorg does not check the scripts of transactions that stay in the mempool. This is what the node
        # does today, not a requirement: the spends are valid at every height, so dropping them is safe too.
        assert_equal(self.in_mempool(sent), sorted(VALID))
        self.generateblock(node, output=self.wallet.get_address(), transactions=sorted(sent))

        self.log.info("Loading the mempool at a tip of H - 2 drops them")
        node.invalidateblock(node.getbestblockhash())
        assert_equal(node.getblockcount(), height - 2)
        # Disconnecting that block submits its transactions again, under the rules for the next block.
        assert_equal(self.in_mempool(sent), [])
        node.reconsiderblock(blocks[1])
        assert_equal(node.getblockcount(), height)
        self.send(utxos, VALID)
        node.invalidateblock(blocks[1])
        assert_equal(self.in_mempool(sent), sorted(VALID))
        # A restart keeps the invalidated blocks, so the tip stays at H - 2.
        assert not self.restart(height, nonstandard=False)
        assert_equal(node.getblockcount(), height - 2)
        assert_equal(self.in_mempool(sent), [])


if __name__ == '__main__':
    MempoolHashstonePersistTest(__file__).main()
