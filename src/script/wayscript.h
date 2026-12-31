// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_WAYSCRIPT_H
#define BITCOIN_SCRIPT_WAYSCRIPT_H

#include <crypto/shrincs.h>

#include <cstddef>
#include <cstdint>
#include <span>

class uint256;

/**
 * Keys and signatures of Wayscript, the leaf version 0xc2 of Waystone outputs (BitcoinWaystone/bips
 * pull requests 1 to 3, at 411ae094, e656aaba and 32ad5511).
 *
 * A public key is a key type byte and then the keys of its component schemes. Each bit of a key type
 * selects one scheme. A signature is the signatures of the components, in the same order, and then a
 * hash type byte.
 *
 * These are not the keys and signatures of Hashstone's leaf version 0xc2 (bip-tapscript-c2), which
 * have no key type byte, another P-521 signature scheme and another SHRINCS context.
 */
namespace wayscript {

inline constexpr uint8_t KEY_SECP256K1{0x01}; //!< BIP 340
inline constexpr uint8_t KEY_SECP521R1{0x02}; //!< BIP-Schnorr-secp521r1
inline constexpr uint8_t KEY_SHRINCS{0x40};   //!< BIP 363

inline constexpr size_t SECP256K1_PUBKEY_SIZE{32};
inline constexpr size_t SECP256K1_SIGNATURE_SIZE{64};
inline constexpr size_t SECP521R1_PUBKEY_SIZE{66};
inline constexpr size_t SECP521R1_SIGNATURE_SIZE{131};

inline constexpr int64_t SECP256K1_COST{50};
inline constexpr int64_t SECP521R1_COST{131};

/** Whether key_type is a combination of the three schemes. Any other type, 0x00 included, is unknown. */
constexpr bool IsDefinedKeyType(uint8_t key_type)
{
    return key_type != 0 && (key_type & ~(KEY_SECP256K1 | KEY_SECP521R1 | KEY_SHRINCS)) == 0;
}

/** The size of what follows the key type byte in a public key of a defined type. */
constexpr size_t KeyDataSize(uint8_t key_type)
{
    return (key_type & KEY_SECP256K1 ? SECP256K1_PUBKEY_SIZE : 0) +
           (key_type & KEY_SECP521R1 ? SECP521R1_PUBKEY_SIZE : 0) +
           (key_type & KEY_SHRINCS ? shrincs::PUBKEY_SIZE : 0);
}

/** The size of the component signatures of a defined key type, without that of SHRINCS, which varies. */
constexpr size_t FixedSignatureSize(uint8_t key_type)
{
    return (key_type & KEY_SECP256K1 ? SECP256K1_SIGNATURE_SIZE : 0) +
           (key_type & KEY_SECP521R1 ? SECP521R1_SIGNATURE_SIZE : 0);
}

/** The largest signature of a defined key type, with its hash type byte. */
inline constexpr size_t MAX_SIGNATURE_SIZE{FixedSignatureSize(KEY_SECP256K1 | KEY_SECP521R1) + shrincs::SIGNATURE_SIZE_MAX + 1};

/** What a check of a signature of sig_size > 0 bytes, hash type byte included, takes from the
 *  signature operation budget. Unknown key types cost nothing. The cost of a signature that is too
 *  short for its key type may be negative, and such a signature is invalid. */
constexpr int64_t SignatureCost(uint8_t key_type, size_t sig_size)
{
    if (!IsDefinedKeyType(key_type)) return 0;
    int64_t cost{0};
    if (key_type & KEY_SECP256K1) cost += SECP256K1_COST;
    if (key_type & KEY_SECP521R1) cost += SECP521R1_COST;
    if (key_type & KEY_SHRINCS) cost += static_cast<int64_t>(sig_size) - 1 - static_cast<int64_t>(FixedSignatureSize(key_type));
    return cost;
}

/** Whether a signature (without hash type byte) has a size that one of this defined key type can have. */
bool IsValidSignatureSize(uint8_t key_type, std::span<const unsigned char> sig);

/** BIP-Schnorr-secp521r1 verification: a 131-byte signature, by a 66-byte key, of a message.
 *  Returns false for a signature or key of any other size. Thread-safe. */
bool VerifySecp521r1(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, std::span<const unsigned char> msg);

/** Verify every component of a signature (without hash type byte). pubkey is a whole public key: its
 *  type must be defined and have the right size. The first component signs msg, and each other one
 *  signs a hash of the message and signature before it. */
bool VerifySignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, const uint256& msg);

} // namespace wayscript

#endif // BITCOIN_SCRIPT_WAYSCRIPT_H
