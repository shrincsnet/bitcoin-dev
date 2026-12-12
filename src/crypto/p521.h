// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_P521_H
#define BITCOIN_CRYPTO_P521_H

#include <cstddef>
#include <span>

/**
 * Verification of ECDSA signatures over the NIST curve P-521 (secp521r1), with
 * SHA-512, as in FIPS 186-5 (ECDSA-P521-SHA512). See doc/p2mr-pqc.md.
 *  - public keys are 67-byte compressed SEC 1 points: 0x02 or 0x03 (the parity of
 *    Y) followed by the 66-byte big-endian X coordinate;
 *  - signatures are the 66-byte big-endian r followed by the 66-byte s (the fixed
 *    size form of IEEE P1363 and WebCrypto, not DER);
 *  - the digest is z = int(SHA512(message)). It is 512 bits, fewer than the 521
 *    bits of the order of the curve, so it is used whole and needs no reduction.
 *
 * Both s and n - s are valid: verification does not require a low s. IsLowS()
 * tells which a signature has, for policy.
 *
 * Only verification is implemented. It handles public data only and is not
 * constant time.
 */
namespace p521 {

/** Size of a field element, coordinate or scalar: ceil(521 / 8). */
inline constexpr size_t ELEMENT_SIZE{66};
/** Size of a compressed public key. */
inline constexpr size_t PUBKEY_SIZE{1 + ELEMENT_SIZE};
/** Size of a signature. */
inline constexpr size_t SIGNATURE_SIZE{2 * ELEMENT_SIZE};

/** Whether pubkey is a compressed public key of a point on the curve. */
bool IsValidPubKey(std::span<const unsigned char> pubkey);

/**
 * Verify an ECDSA signature.
 *
 * @return true if and only if sig is a valid signature of message under pubkey,
 *         whether its s is low or high. Malformed input of any size is rejected,
 *         never an error.
 */
bool VerifyECDSA(std::span<const unsigned char> message,
                 std::span<const unsigned char> sig,
                 std::span<const unsigned char> pubkey);

/** Whether sig is SIGNATURE_SIZE bytes with an s of at most n / 2 (rounded down). */
bool IsLowS(std::span<const unsigned char> sig);

} // namespace p521

#endif // BITCOIN_CRYPTO_P521_H
