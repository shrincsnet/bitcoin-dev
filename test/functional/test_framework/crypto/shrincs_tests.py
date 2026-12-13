#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compare the reference SHRINCS message functions with hashlib and hmac."""

from hashlib import sha256
import hmac
import sys
import unittest

from . import shrincs


@unittest.skipUnless(sys.version_info >= (3, 11), "the SHRINCS reference needs Python 3.11")
class TestShrincsMessage(unittest.TestCase):
    def test_maximum_context(self):
        key, seed, root, rand = (bytes(range(i, i + 16)) for i in (0, 16, 32, 48))
        height, index = 247, 7
        other_root = b"\xfe" * 16
        for stateful in (False, True):
            leaf = bytes([height]) + index.to_bytes(8, "big") if stateful else b""
            # Include the HMAC key block in the first count. Both inputs
            # include the two-byte header, 255-byte context and other root.
            bound_prefix = 2 + 255 + len(other_root)
            prf_prefix = 64 + len(seed) + len(leaf) + bound_prefix
            hash_prefix = len(rand + seed + root + leaf) + bound_prefix
            for prefix in (prf_prefix, hash_prefix):
                # 55/56 straddles padding into an extra block, 63/0 a block end.
                for end in (55, 56, 63, 0):
                    size = (end - prefix) % 64
                    msg = bytes(range(size))
                    for length in (255, 254):
                        with self.subTest(stateful=stateful, prefix=prefix, end=end, length=length):
                            # Shortening the context moves one 0xfe byte to the
                            # message. Only the length byte of the input changes.
                            ctx = bytes(range(length))
                            suffix = msg if length == 255 else b"\xfe" + msg
                            bound = bytes([0, length]) + ctx + other_root + suffix
                            expected = bytes([0, length]) + bytes(range(254)) + b"\xfe" * 17 + msg
                            self.assertEqual(bound, expected)

                            mac_key = key + b"\xff" * 48 if stateful else key
                            mac = hmac.digest(mac_key, seed + leaf + expected, "sha256")[:16]
                            inner = sha256(rand + seed + root + leaf + expected).digest()
                            digest = sha256(rand + seed + inner + (leaf if stateful else bytes(4))).digest()
                            if stateful:
                                self.assertEqual(shrincs.PRF_msg_sf(key, seed, height, index, bound), mac)
                                self.assertEqual(shrincs.H_msg_sf(rand, seed, root, height, index, bound), digest)
                            else:
                                self.assertEqual(shrincs.PRF_msg_sl(key, seed, bound), mac)
                                self.assertEqual(shrincs.H_msg_sl(rand, seed, root, bound), digest)
