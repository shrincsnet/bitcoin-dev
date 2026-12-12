# Pay-to-Merkle-Root with SHRINCS and P-521

This branch implements, as a soft fork that no network activates by default, the
design of [Design for a Bitcoin cryptography upgrade][design] (Delving Bitcoin,
7 December 2026):

- a new output type, Pay-to-Merkle-Root (P2MR, [BIP 360][bip360]): a Merkle tree of
  scripts with no key path;
- a **PQC leaf version** whose signatures are [SHRINCS][shrincs], or a hybrid of
  SHRINCS and P-521, or a hybrid of SHRINCS, P-521 and secp256k1;
- an **ECC leaf version** whose signatures are ECDSA signatures over the NIST
  curve P-521 (secp521r1), or a hybrid of P-521 and secp256k1;
- a **Tripwire** that disables the ECC leaf version.

secp256k1 is only ever offered as a part of a hybrid key, as in the design post
as edited on 8 December 2026 ("add a hybrid secp256k1 option to both leaf
versions"). In the PQC and ECC leaf versions there is no key that a secp256k1
signature alone signs for. (From the activation of [HashCover](#hashcover-op_checkshrincs-in-tapscript-and-tapscript-leaves-in-p2mr),
P2MR leaves of version `0xc0` run BIP 342 tapscript, where secp256k1 keys sign
alone, and which the Tripwire does not disable.)

**Signet reset.** The secp256k1 hybrid key types change the consensus rules of
P2MR from its activation height: key type `0x07` was an unknown (anyone-can-spend)
type before, and 98-byte keys of the ECC leaf version were unknown too. There is
no new deployment. A signet that ran the earlier rules must be started again from
a new genesis (or a new `signetchallenge`), with all nodes on this version.

**Signet reset: P-521 is ECDSA.** P-521 signatures were Schnorr signatures (BIP 340
carried over to P-521, with 66-byte x-only keys). They are now ECDSA with SHA-512,
with 67-byte compressed keys, in both leaf versions. Every P-521 key, signature,
key size and the Tripwire output change. There is no deployment for this either:
a signet that ran the Schnorr rules must be started again.

The design post is a sketch, not a specification. Where it leaves a choice open,
this document says what the code does: those choices are this branch's own, and
are listed under [Choices this branch makes](#choices-this-branch-makes). It is a
prototype for test networks. Nobody has reviewed it.

## Output and address

A P2MR output is a witness program of version 2 and 32 bytes, the Merkle root of
the script tree:

    OP_2 <32-byte Merkle root>

Its address is the bech32m encoding of that program: `bc1z...` on mainnet,
`tb1z...` on signet and testnet, `bcrt1z...` on regtest. The RPCs call the output
type `witness_v2_p2mr`.

Leaf and branch hashes are those of BIP 341 (`TapLeaf` and `TapBranch` tagged
hashes). There is no internal key and no tweak.

## Spending

The witness is that of a Taproot script path spend:

    <stack element> ... <script> <control block> [annex]

- There must be at least two elements. If there are three or more and the last
  one starts with `0x50`, it is the annex.
- The control block is `1 + 32m` bytes, for `0 <= m <= 128`: one byte, then the
  Merkle branch. The lowest bit of the first byte must be 1. The other seven bits
  are the leaf version.
- The root computed from the script, the leaf version and the branch must equal
  the witness program.
- If `m = 0` (a tree of a single leaf), the spend is valid without running the
  script, unless the leaf is of version `0xc0` and HashCover is active:
  **anyone can spend a tree of a single leaf of version `0xc2` or `0xc4`**. BIP
  360 0.12 reserved these for later soft forks. Always build trees of two leaves
  or more for those leaf versions.
- Otherwise the script runs under the rules of its leaf version:

| Leaf version | Control byte | Rules |
|---|---|---|
| `0xc0` | `0xc1` | BIP 342 tapscript, at every depth, once HashCover is active; until then, as any other |
| `0xc2` | `0xc3` | PQC leaf version |
| `0xc4` | `0xc5` | ECC leaf version |
| any other | | valid without running the script; non-standard |

Leaf version `0xc0` is BIP 342 tapscript with secp256k1 keys and
`OP_CHECKSHRINCS*`, as in BIP 360 0.13.0 and in HashCover, from the activation
of HashCover (see below). Before it, it is among the undefined leaf versions.

Both leaf versions are BIP 342 tapscript with different public keys: the same
opcodes, `OP_SUCCESSx`, `OP_CHECKSIGADD`, no `OP_CHECKMULTISIG`, minimal
`OP_IF`, and the same validation weight budget of 50 units per signature check
with a non-empty signature. The signature message is that of BIP 342 (`ext_flag`
1, with the tapleaf hash, which commits to the leaf version).

### The PQC leaf version (0xc2)

The first byte of a public key is its type:

| Type | Schemes | Public key | Size |
|---|---|---|---|
| `0x01` | SHRINCS | type, 48-byte SHRINCS key | 49 |
| `0x03` | SHRINCS + P-521 | type, 48-byte SHRINCS key, 67-byte compressed P-521 key | 116 |
| `0x07` | SHRINCS + P-521 + secp256k1 | type, 48-byte SHRINCS key, 67-byte compressed P-521 key, 32-byte x-only secp256k1 key | 148 |

The type is a bitmask of the schemes: `0x01` SHRINCS, `0x02` P-521, `0x04`
secp256k1. Keys go strongest first; signatures go weakest first.

- A key of type `0x01`, `0x03` or `0x07` with any other size fails the script,
  with or without a signature.
- Every other type (`0x02`, `0x04`, `0x05`, `0x06`, ...) is an unknown public key
  type, as in BIP 342: a check with a
  non-empty signature succeeds. This is how later soft forks add schemes. It is
  non-standard. Note that a bare 67-byte P-521 key starts with `0x02` or `0x03`:
  in this leaf version it is an unknown key or an invalid SHRINCS+P-521 key, never
  a P-521 key.
- An empty key fails the script. An empty signature makes the check false, as in
  BIP 342.

A signature ends in a **hash type byte, which is not optional** and not `0x00`:
SHRINCS signatures vary in size, so the size cannot tell whether the byte is
there. The values are those of BIP 341 (`0x01`-`0x03`, `0x81`-`0x83`).

The signature message is that of BIP 342 with **`key_version` set to the key
type** (`0x01`, `0x03` or `0x07`), so a signature for one type is not valid for
another. Call its hash `m`.

- **SHRINCS key (`0x01`):** the signature is a SHRINCS signature of the 32 bytes
  `m`, with an empty context, then the hash type. A SHRINCS signature is 548 to
  4619 bytes when stateful and 5777 bytes when stateless.
- **Hybrid key (`0x03`):** the signature is a 132-byte P-521 ECDSA signature
  `e` of `m`, then a SHRINCS signature of the 164 bytes `m || e` with an empty
  context, then the hash type. Both must verify. This is the "sequential
  combiner" of [Separate leaf types for ECC and PQC scripts][leaves]: forging
  takes breaking both schemes, and replacing the P-521 part of a transaction's
  signature takes the SHRINCS key.
- **SHRINCS + P-521 + secp256k1 key (`0x07`):** the signature is a 64-byte BIP 340
  signature `k` of `m`, then a 132-byte P-521 ECDSA signature `e` of the 96 bytes
  `m || k`, then a SHRINCS signature of the 228 bytes `m || k || e` with an empty
  context, then the hash type. All three must verify. The secp256k1 key must be a
  valid BIP 340 x-only key, or the check fails.

The general rule, of which the three types are cases: **the signatures go weakest
first (secp256k1, P-521, SHRINCS, of those the key has), and each signs `m`
followed by every signature byte before it.** They are checked in that order, and
the first that fails fails the script with its own error (`Invalid secp256k1
Schnorr signature of a P2MR hybrid key`, `Invalid P-521 ECDSA signature`,
`Invalid SHRINCS signature`). Replacing the signature of a weaker scheme takes the
keys of all the stronger ones.

| Type | Signature | Size |
|---|---|---|
| `0x01` | SHRINCS(`m`) ‖ ht | 549 to 5778 |
| `0x03` | P521(`m`) ‖ SHRINCS(`m‖e`) ‖ ht | 681 to 5910 |
| `0x07` | BIP340(`m`) ‖ P521(`m‖k`) ‖ SHRINCS(`m‖k‖e`) ‖ ht | 745 to 5974 |

Stack elements and pushes can be **6000 bytes** in this leaf version (520 in
tapscript). The largest signature, a type `0x07` one with a stateless SHRINCS
signature, is 5974 bytes.

### The ECC leaf version (0xc4)

BIP 342 with P-521 in place of secp256k1. As in BIP 342, the size of a public key
is its type:

| Key size | Public key | Signature | `key_version` |
|---|---|---|---|
| 67 | compressed P-521 key | P521(`m`) [‖ ht]: 132 or 133 bytes | `0x00` |
| 99 | compressed P-521 key ‖ x-only secp256k1 key | BIP340(`m`) ‖ P521(`m‖k`) [‖ ht]: 196 or 197 bytes | `0x06` |
| any other non-zero | unknown public key type | | |

- The hash type is there if the signature is one byte longer than without it,
  and must not be `0x00` then, as in BIP 342.
- For a 99-byte key, the signature is a 64-byte BIP 340 signature `k` of `m`, then
  a 132-byte P-521 ECDSA signature of the 96 bytes `m || k`: the rule of the PQC
  leaf version. Both must verify, secp256k1 first. `key_version` is `0x06`, the
  bitmask of P-521 and secp256k1, so that a signature for a 67-byte key is never
  valid for a 99-byte one and the other way around.
- Stack elements are at most 520 bytes.

This leaf version has no post-quantum key, and the PQC leaf version has no key
that P-521 (or P-521 and secp256k1) alone signs for. A script is therefore in one world or the other, and
disabling the ECC leaf version disables every ECC-only spending path at once.
**Every output is expected to have a PQC leaf as well.**

### ECDSA signatures over P-521

ECDSA as in FIPS 186-5 / SEC 1, over P-521 with SHA-512 (ECDSA-P521-SHA512, as in
WebCrypto and OpenSSL). `p` is the field size `2^521 - 1`, `n` the order of the
curve, `G` its generator, and numbers are 66 bytes, big-endian.

- A public key is a **67-byte compressed SEC 1 point**: `0x02` (even Y) or `0x03`
  (odd Y), then the X coordinate. Any other prefix, an X coordinate that is not
  below `p` or not on the curve, and any other size fail the check. Uncompressed
  keys are not accepted.
- A signature is the **132-byte `r || s`**, each 66 bytes (the fixed-size form of
  IEEE P1363 and WebCrypto), not DER.
- To verify a signature `(r, s)` of a message `M` (`m`, or `m` followed by the
  signatures before it, see above) under the key `Q`: fail unless `0 < r < n` and
  `0 < s < n`. Let `z = int(SHA512(M))`: it is 512 bits, fewer than the 521 of `n`,
  so it is used whole. Let `w = s^-1 mod n`, `u1 = z*w mod n`, `u2 = r*w mod n` and
  `R = u1*G + u2*Q`. Fail if `R` is the point at infinity or `x(R) mod n != r`.

**Low s is policy, not consensus.** ECDSA signatures are malleable: if `(r, s)` is
valid, so is `(r, n - s)`. Consensus accepts both. The mempool, as for ECDSA in
legacy scripts, refuses a spend whose P-521 signature has `s > n / 2`
(`SCRIPT_VERIFY_LOW_S`, "Non-canonical signature: S value is unnecessarily
high"), in both leaf versions. In a hybrid signature of the PQC leaf version the
SHRINCS signature covers the P-521 one, so only the holder of the SHRINCS key can
change `s` there; a bare P-521 or P-521+secp256k1 signature in the ECC leaf version
can be changed by anyone, which changes the wtxid but not the txid.

Signing is not part of the consensus rules. The reference signer,
`test/functional/test_framework/crypto/p521.py`, takes its nonces from RFC 6979
with HMAC-SHA512 (checked against the P-521/SHA-512 example of RFC 6979 appendix
A.2.7) and returns the low `s`. Signers must not take the nonce from 512 bits of
hash output reduced modulo `n`: its top bits would be biased (CVE-2024-31497).
`src/test/data/p521_ecdsa_vectors.json`, written by
`contrib/p2mr/gen_p521_ecdsa_vectors.py`, has valid and invalid signatures, with
high and low `s`, whose verdicts were checked against OpenSSL.

## The Tripwire

The Tripwire output is the P2MR output with two leaves, both `<K> OP_CHECKSIG` of
the ECC leaf version, where `K` is a compressed P-521 key with no known secret key:
the point with an even Y (prefix `0x02`) whose X coordinate is the first of
`SHA512("P2MR/Tripwire/P-521" || i)`, for the byte `i = 0, 1, ...`, that is the X
coordinate of a point on the curve (`i = 0`):

    02
    0000bfe86a12f143db5220fa5bd86835014a0e76e7cfa755febe50605ecd89c1b2
    5cec53c71b436fe869b5f23ef380e0b85791fde78ff190f76f9341a05414474ad8

`getp2mrtripwireinfo` returns its script and address. Anyone can pay to it.

Once P2MR is active, **a block that spends an output with the Tripwire script
trips the Tripwire. Every later block is invalid if any of its transactions
spends through the ECC leaf version**, whatever the script. The block that trips
it may still have such spends.

The Tripwire is not a security mechanism: only someone who can break P-521 and
cooperates can trip it. It writes into the consensus rules that ECC-only spending
ends when P-521 breaks, so that a later soft fork that disables the ECC leaf
version takes nothing from anyone who followed the rule above.

The node records the tripping in the UTXO set, as a coin at an outpoint that no
transaction has, with the height of the tripping block and a script that cannot be
satisfied. A reorganization of that block removes it. When the Tripwire trips,
the mempool drops the transactions that may spend through the ECC leaf version,
and refuses new ones.

## Standardness

On a network where P2MR is active, these are valid in a block but not relayed:
unknown leaf versions, trees of a single leaf (other than of version `0xc0`, once
HashCover is active), unknown public key types, `OP_SUCCESSx`, an annex, stack
elements of more than 197 bytes (the largest signature, of a 99-byte key with a
hash type) in a spend of the ECC leaf version, and stack elements of more than 80
bytes in a spend of leaf version `0xc0`, as in Taproot (5778 bytes if its script
contains `OP_CHECKSHRINCS*`, see HashCover below). Paying to a P2MR address is standard everywhere.

On a network where P2MR is not active, a witness v2 output is what it was:
anyone can spend it in a block, and spending it is non-standard.

## HashCover: OP_CHECKSHRINCS in tapscript, and tapscript leaves in P2MR

[HashCover][hashcover] makes two changes: SHRINCS signatures in BIP 342 tapscript,
and P2MR outputs whose leaves of version `0xc0` run tapscript. Tapscript is the
script of leaf version `0xc0`, of Taproot (witness v1, `bc1p...`/`tb1p...`
addresses) and of P2MR (witness v2).
This branch implements its BIP draft, [bip-checkshrincs][bip-checkshrincs],
following its reference implementation ([bitcoin-hashcover/bitcoin
`81b42da2ec`][hashcover-ref]):

| Opcode | Value | Replaces |
|---|---|---|
| `OP_CHECKSHRINCS` | `0xd2` | `OP_SUCCESS210` |
| `OP_CHECKSHRINCSVERIFY` | `0xd3` | `OP_SUCCESS211` |
| `OP_CHECKSHRINCSADD` | `0xd4` | `OP_SUCCESS212` |

- A key is a bare 48-byte SHRINCS public key. An empty key fails the script; a
  key of any other size is an unknown key type, which any non-empty signature
  satisfies (and which relay refuses), as in `OP_CHECKSIG*`.
- The signature is a SHRINCS signature of the BIP 342 signature message with
  `key_version` `0x03`, under the context `"bitcoin/tapscript"`. Its first byte,
  the indicator, fixes its size (5777 bytes when it is 255, stateless; otherwise
  548 to 4619 bytes, stateful): one more byte is a hash type, which must not be
  `0x00`.
- A non-empty signature to a 48-byte key costs 750 units of validation weight
  when its indicator is 255 and 75 otherwise. Checks with other keys cost
  nothing.
- A tapscript that contains one of the opcodes anywhere, even in a branch that
  does not run, may have initial stack elements over 520 bytes. No opcode may
  produce or copy one (`OP_DUP`, `OP_2DUP`, `OP_3DUP`, `OP_OVER`, `OP_2OVER`,
  `OP_PICK`, `OP_TUCK`, `OP_IFDUP` fail on them); moves and consumption are
  allowed, and the final stack element must not be one.

**P2MR leaves of version `0xc0`.** HashCover's P2MR is BIP 360 0.13.0 as its
reference implementation has it: leaves of version `0xc0` run BIP 342 tapscript at
every depth of the tree, a tree of a single leaf included. With HashCover, this
branch's P2MR does the same, so the opcodes work there as in Taproot. The two
P2MRs differ in the other leaf versions only:

| P2MR leaf | HashCover's reference | this branch, with HashCover |
|---|---|---|
| `0xc0` | tapscript, at every depth | tapscript, at every depth |
| `0xc2` | valid without running | PQC leaf version (a tree of one leaf: anyone can spend) |
| `0xc4` | valid without running | ECC leaf version (a tree of one leaf: anyone can spend) |
| any other | valid without running | valid without running |

The leaf versions `0xc2` and `0xc4` keep their rules: `0xd2` to `0xd4` are still
`OP_SUCCESSx` there, and `0xc2` still allows copies of its 6000-byte elements.
The Tripwire disables the ECC leaf version (`0xc4`) alone: spends through
leaves of version `0xc0`, which can be by secp256k1 keys alone, stay valid after
it trips. HashCover does not have a Tripwire.

**Activation.** Both changes are the buried deployment `hashcover`. **SHRINCSnet
enforces it from block 1850**: a signet node whose `signetchallenge` is that of
SHRINCSnet sets the height itself, with no configuration. Elsewhere it is active
at no height unless set with `-testactivationheight=hashcover@<height>`, which
also moves it on SHRINCSnet (on every node of the network, or none). Before the
activation height the opcodes are `OP_SUCCESSx` and P2MR leaves of version `0xc0`
are of an undefined version, as they are on a node without this version: it is a
soft fork.

**Relay.** Bitcoin Core limits standard tapscript stack items to 80 bytes, and the
HashCover BIP keeps that limit, so SHRINCS signatures would not relay. **SHRINCSnet
relaxes it, as policy only:** in a spend through a leaf of version `0xc0` (of Taproot
or of P2MR) whose script contains `OP_CHECKSHRINCS*`, stack items may be up to 5778
bytes, the largest SHRINCS signature with its hash type. Other tapscripts keep the
80-byte limit. Before HashCover is active the opcodes are `OP_SUCCESSx`, which
mempools refuse anyway.

`src/test/data/hashcover_script_assets.json` is the shared vector file of the
reference implementation, unchanged. The `hashcover_tests` unit test runs all 86
entries: the 83 that do not spend a leaf of version `0xc2` give the reference's
results, and the 3 that do fail here, as `0xc2` is the PQC leaf version.
`test/functional/feature_hashcover.py` checks each rule of bip-checkshrincs in
blocks, and `test/functional/feature_hashcover_p2mr.py` makes every spend of the
reference's `feature_p2mr.py`; both check the activation at height 1850 in blocks
and in the mempool.

## Running a signet with it

P2MR is a buried deployment named `p2mr`, at no height on any network. Set the
height on every node of the network:

    # bitcoin.conf
    signet=1
    [signet]
    signetchallenge=<your challenge script, hex>
    # Optional: a block every 150 seconds instead of every ten minutes.
    signetblocktime=150
    testactivationheight=p2mr@1

All nodes of the network must use the same height, and a node without this branch
(or without the option) does not enforce the rules: it follows the chain as long
as the miners enforce them, which is what makes this a soft fork. Mine with
`contrib/signet/miner` as on any custom signet (see `contrib/signet/README.md`).

`getdeploymentinfo` shows the deployments (`p2mr`, and `hashcover` where it has a
height) and the `P2MR` and `CHECKSHRINCS` script flags, and
`P2MR_ECC_DISABLED` is added to the flags of the mempool and of new blocks once
the Tripwire is tripped.

To see the Tripwire work on a test network, give every node a key you have the
secret key of:

    testp2mrtripwirekey=<67-byte compressed P-521 public key, hex>

This changes the consensus rules of the network: do it on all nodes or none.

`contrib/p2mr/demo.py` pays a P2MR output from the node's wallet and spends it
through a SHRINCS leaf, a SHRINCS+P-521 leaf, a SHRINCS+P-521+secp256k1 leaf, a
P-521 leaf and a P-521+secp256k1 leaf, with the test-only signers of the
functional test framework:

    contrib/p2mr/demo.py --cli="build/bin/bitcoin-cli -datadir=<dir>"

## Test vectors for other implementations

`src/test/data/p2mr_hybrid_secp256k1_vectors.json` has spends of both secp256k1
hybrid key types, valid and invalid, with the secret keys, the public keys as
pushed, the leaf script, the control block, the unsigned and signed transactions,
the prevouts, the signature message and each part of the signature with the
message it signs. `contrib/p2mr/gen_hybrid_secp256k1_vectors.py` writes it,
deterministically, and the `p2mr_tests` unit test checks it against the consensus
code. `src/test/data/p2mr_script_vectors.json` has every spend of
`test/functional/feature_p2mr.py`, with the result under each set of rules (run
the test with `TEST_DUMP_DIR` set to write it). The signers are in
`test/functional/test_framework/p2mr.py`.

## Choices this branch makes

The design post does not settle these. The code picks one answer for each.

| Question | Here |
|---|---|
| P-521 signature scheme | ECDSA with SHA-512; 67-byte compressed keys; 132-byte `r ‖ s` signatures; low `s` required by policy only |
| Leaf version numbers | `0xc2` for PQC, `0xc4` for ECC |
| How a PQC key says what it is | first byte, a bitmask: `0x01` SHRINCS, `0x03` SHRINCS+P-521, `0x07` SHRINCS+P-521+secp256k1 |
| Hybrid signature | sequential combiner: weakest first, each part signs the message and the signatures before it |
| Hash type in the PQC leaf version | a byte that is always there |
| SHRINCS context | empty |
| `key_version` | the key type in the PQC leaf version; 0 for 67-byte keys and `0x06` for 99-byte keys in the ECC one |
| secp256k1 | only as the weakest part of a hybrid key, BIP 340 over the 32-byte message |
| Element size limit in the PQC leaf version | 6000 bytes |
| Validation weight | 50 per signature check, as in BIP 342, for every scheme |
| Trees of a single leaf | anyone can spend, as in BIP 360 0.12; with HashCover, one of version `0xc0` runs, as in BIP 360 0.13.0 |
| Tripwire trigger | a block spends an output with the Tripwire script |
| When the ECC leaf version stops | from the block after the tripping one |
| Tripwire key | hash to an X coordinate with SHA-512, see above |
| SHRINCS | BIP draft 0.2.0 ([bitcoin/bips#2407][shrincs-bip]), commit `4a01ad55578d`; it verifies exactly as the commit `f6ec72bce483` that the post links |

The PQC leaf version follows the conventions of the [CHECKSIGMUX draft][mux]
(type byte, hash type that is always there, `key_version`, 6000-byte elements),
with the type `0x01` that implementations of that draft use for SHRINCS. It does
not define type `0x02`, which that draft's companion document gives to BIP 340
over secp256k1: here the types are bitmasks of schemes, and secp256k1 alone is
not offered.

## Limits

- **Not reviewed.** The SHRINCS and P-521 verifiers are new code, checked against
  the reference implementation of the SHRINCS draft and against an independent
  Python implementation of P-521, whose verdicts were checked against OpenSSL. SHRINCS itself is a draft BIP, and its
  security analysis is new.
- **No signing in the node.** The wallet, descriptors, PSBT and `signrawtransaction`
  know nothing of P2MR. The wallet can pay to a P2MR address and nothing else.
  The only signers are the test-only ones in `test/functional/test_framework`.
- **P-521 verification is slow:** about 0.7 ms per signature on one core of the
  machine this was written on, some 25 times a secp256k1 Schnorr signature. By
  that figure, a block full of them (about 20,000) would take 15 to 20 seconds
  of CPU to check, spread over the script threads; this was not measured. SHRINCS takes about 0.1 ms (stateful) to 0.6 ms
  (stateless) with the portable SHA-256, less with SHA-NI. The validation weight
  rule does not account for the difference.
- Without `unsigned __int128` (32-bit targets, MSVC) the P-521 code falls back
  to a portable 128-bit type and is slower still.
- Once the Tripwire is tripped, `gettxoutsetinfo` counts its marker coin, and the
  coinstats index, which does not, disagrees with it by that one coin.
- The fuzz targets and benchmarks do not cover the new code.

[design]: https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338
[hashcover]: https://hashcover.org/
[bip-checkshrincs]: https://github.com/bitcoin/bips/compare/master...bitcoin-hashcover:bips:p2mr-checkshrincs
[hashcover-ref]: https://github.com/bitcoin-hashcover/bitcoin/tree/p2mr-checkshrincs
[leaves]: https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288
[bip360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
[shrincs]: https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/SHRINCS.md
[shrincs-bip]: https://github.com/bitcoin/bips/pull/2407
[mux]: https://github.com/pqc-workgroup/CHECKSIGMUX
