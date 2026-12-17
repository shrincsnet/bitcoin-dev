// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SHRINCS_H
#define BITCOIN_CRYPTO_SHRINCS_H

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * Verification of SHRINCS signatures.
 *
 * SHRINCS is a hash-based signature scheme with a compact stateful signing
 * path (FXMSS over WOTS+C) and a stateless fallback (an SLH-DSA variant),
 * both committed to by one 48-byte public key. This implements the SHRINCS BIP
 * draft 0.2.0 (https://github.com/bitcoin/bips/pull/2407), built from
 * https://github.com/SHRINCS/shrincs-bip, commit 4a01ad55578d83931ffa4b29f6a8931691725a12.
 *
 * Only verification is implemented: nothing here handles secret data.
 */
namespace shrincs {

/** Size of a public key: pk_seed || sl_root || sf_root. */
inline constexpr size_t PUBKEY_SIZE{48};
/** Smallest and largest stateful signature. */
inline constexpr size_t STATEFUL_SIGNATURE_SIZE_MIN{548};
inline constexpr size_t STATEFUL_SIGNATURE_SIZE_MAX{4619};
/** Size of every stateless signature. */
inline constexpr size_t STATELESS_SIGNATURE_SIZE{5777};
/** Largest signature of either kind. */
inline constexpr size_t SIGNATURE_SIZE_MAX{STATELESS_SIGNATURE_SIZE};
/** Largest context string. Its length is written as one byte (WriteContext in
 *  shrincs.cpp), so this cannot exceed 255. */
inline constexpr size_t CONTEXT_SIZE_MAX{255};
/** The indicator (first) byte of a stateless signature. Any other value is the
 *  height of the leaf that made a stateful signature. */
inline constexpr uint8_t STATELESS_INDICATOR{255};

/**
 * The size of every well-formed signature whose first (indicator) byte is
 * indicator: STATELESS_SIGNATURE_SIZE for 255, else that of a stateful
 * signature by a leaf at depth 255 - indicator.
 */
size_t SignatureSize(uint8_t indicator);

/**
 * Verify a SHRINCS signature (shrincs_verify in the specification).
 *
 * @param[in] message  The signed message.
 * @param[in] sig      The signature, stateful or stateless.
 * @param[in] ctx      The context string, at most CONTEXT_SIZE_MAX bytes.
 * @param[in] pubkey   The public key.
 * @return true if and only if the signature is valid. Malformed input of any
 *         size is rejected, never an error.
 */
bool Verify(std::span<const unsigned char> message,
            std::span<const unsigned char> sig,
            std::span<const unsigned char> ctx,
            std::span<const unsigned char> pubkey);

} // namespace shrincs

#endif // BITCOIN_CRYPTO_SHRINCS_H
