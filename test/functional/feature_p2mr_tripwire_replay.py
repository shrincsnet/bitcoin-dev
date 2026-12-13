#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Recover the P2MR Tripwire marker after an interrupted coins flush."""

from feature_p2mr import ACTIVATION_HEIGHT, ANYONE, Case, P2MRTest
from test_framework.p2mr import p2mr_tripwire_script, sign_ecc
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class TripwireReplayTest(P2MRTest):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        victim, control = self.nodes[:2]
        self.wallet = MiniWallet(victim)
        self.generate(self.wallet, 10, sync_fun=self.sync_blocks)
        self.generate(victim, ACTIVATION_HEIGHT - victim.getblockcount(), sync_fun=self.sync_blocks)

        script, leaf = p2mr_tripwire_script(self.tripwire_pubkey)
        (outpoint, spent), = self.fund([script])
        self.confirm()
        trip = self.spend(
            outpoint,
            spent,
            leaf,
            Case("Tripwire", None, lambda s: [sign_ecc(self.tripwire_seckey, s.sighash(0))]),
        )

        # Keep the victim at the parent block while the control connects the
        # tripping block. A one-byte DB batch guarantees a partial write;
        # -dbcrashratio=1 exits after its first partial batch.
        self.disconnect_nodes(0, 1)
        self.restart_node(0, extra_args=self.extra_args[0].copy() + ["-dbbatchsize=1", "-dbcrashratio=1"])
        self.generateblock(control, ANYONE, [trip.serialize().hex()], sync_fun=lambda: None)
        trip_hash = control.getbestblockhash()
        assert_equal(victim.submitblock(control.getblock(trip_hash, 0)), None)
        assert_equal(victim.getbestblockhash(), trip_hash)

        try:
            victim.gettxoutsetinfo()
        except Exception:
            pass  # The simulated crash drops the RPC connection.
        victim.wait_until_stopped(expected_ret_code=0)

        self.start_node(0, self.extra_args[0].copy())
        assert_equal(victim.getbestblockhash(), trip_hash)
        assert_equal(victim.getp2mrtripwireinfo()["tripped"], True)
        assert_equal(victim.getp2mrtripwireinfo()["height"], control.getblockcount())
        assert_equal(victim.gettxoutsetinfo()["hash_serialized_3"], control.gettxoutsetinfo()["hash_serialized_3"])


if __name__ == "__main__":
    TripwireReplayTest(__file__).main()
