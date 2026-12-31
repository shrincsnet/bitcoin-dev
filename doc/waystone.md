# Waystone in witness version 3

This branch adds Waystone outputs and Wayscript next to Hashstone (P2MR and leaf version 0xc2 of
bip-tapscript-c2). It implements these drafts of [BitcoinWaystone/bips](https://github.com/BitcoinWaystone/bips):

| Draft | Commit |
|---|---|
| BIP-Wayscript (pull request 1) | `411ae09456` |
| BIP-Waystone (pull request 2) | `e656aaba7c` |
| BIP-Schnorr-secp521r1 (pull request 3) | `32ad551193` |

## The difference with the drafts

The drafts use witness version 2, and leaf version 0xc2 in it. Hashstone gives that same leaf version
other rules, and the Merkle root of a tree is the same under both, so one output could be spent by
either set of rules. Here Waystone outputs have **witness version 3**: `OP_3 <32-byte Merkle root>`,
addresses `tb1r...` on signets. Where the drafts say "P2MR output", read "witness v3 output with a
32-byte program". That includes the hash of all annexes in the signature message, where inputs that
spend witness v2 outputs count as inputs of another type, with an empty annex. Everything else is as
in the drafts, leaf version 0xc2 included.

Outputs with witness versions 1 and 2 keep their rules.

## Activation

The rules are the buried deployment `waystone`, separate from `hashstone`. They are active from height 1
on regtest and never on other networks, unless set with `-testactivationheight=waystone@<height>`, which
can be given together with `-testactivationheight=hashstone@<height>`. This is a soft fork. Before the
activation height anyone can spend a witness v3 output, and nodes do not relay such spends by default.

## Not included

The wallet can pay to these addresses, but cannot sign for them.
`test/functional/test_framework/waystone.py` has a signer for tests.

## Tests

`src/test/wayscript_tests.cpp` (with the vectors of BIP-Schnorr-secp521r1), `src/test/fuzz/wayscript.cpp`
and `test/functional/feature_waystone.py`. The code has had no independent review.
