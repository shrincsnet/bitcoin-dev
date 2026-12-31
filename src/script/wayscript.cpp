// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/wayscript.h>

#include <crypto/p521/schnorr_equation.h>
#include <crypto/shrincs.h>
#include <hash.h>
#include <pubkey.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cassert>

namespace wayscript {
namespace {

const HashWriter HASHER_COMBINE{TaggedHash("TapCombine")};
const HashWriter HASHER_SECP521R1_CHALLENGE{TaggedHash("secp521r1-schnorr/challenge")};

constexpr std::array<unsigned char, 8> SHRINCS_CONTEXT{'b', 'i', 't', 'c', 'o', 'i', 'n', '0'};

// Bits of the header byte that starts every encoding of BIP-Schnorr-secp521r1.
constexpr uint8_t HEADER_X_TOP{0x01};    //!< Bit 520 of X
constexpr uint8_t HEADER_Y_ODD{0x02};    //!< The parity of Y
constexpr uint8_t HEADER_S_TOP{0x04};    //!< Bit 520 of the scalar
constexpr uint8_t HEADER_HAS_POINT{0x08};
constexpr uint8_t HEADER_HAS_SCALAR{0x10};
constexpr uint8_t HEADER_POINT_BITS{HEADER_X_TOP | HEADER_Y_ODD};

using Encoded = std::array<unsigned char, SECP521R1_PUBKEY_SIZE>;

/** first, and then the 65 bytes of rest. */
Encoded WithFirstByte(uint8_t first, std::span<const unsigned char> rest)
{
    Encoded out;
    assert(rest.size() == out.size() - 1);
    out[0] = first;
    std::ranges::copy(rest, out.begin() + 1);
    return out;
}

/** The first byte of a point in the encoding of bitcoin_p521_schnorr_equation. */
constexpr uint8_t PackedFirstByte(uint8_t header)
{
    return (header & HEADER_Y_ODD ? 0x80 : 0x00) | (header & HEADER_X_TOP ? 0x01 : 0x00);
}

} // namespace

bool VerifySecp521r1(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, std::span<const unsigned char> msg)
{
    if (pubkey.size() != SECP521R1_PUBKEY_SIZE || sig.size() != SECP521R1_SIGNATURE_SIZE) return false;
    // The other bits of a header are those of its contents, or zero.
    if ((pubkey[0] & ~HEADER_POINT_BITS) != HEADER_HAS_POINT) return false;
    if ((sig[0] & ~(HEADER_POINT_BITS | HEADER_S_TOP)) != (HEADER_HAS_POINT | HEADER_HAS_SCALAR)) return false;

    const auto r_bytes{sig.subspan(1, 65)};
    const Encoded r{WithFirstByte(PackedFirstByte(sig[0]), r_bytes)};
    const Encoded p{WithFirstByte(PackedFirstByte(pubkey[0]), pubkey.subspan(1))};
    const Encoded s{WithFirstByte(sig[0] & HEADER_S_TOP ? 1 : 0, sig.subspan(66))};

    // The challenge hashes R in the encoding of a point alone, not as it is in the signature.
    const Encoded r_point{WithFirstByte(HEADER_HAS_POINT | (sig[0] & HEADER_POINT_BITS), r_bytes)};
    const uint256 challenge{(HashWriter{HASHER_SECP521R1_CHALLENGE} << r_point << pubkey << msg).GetSHA256()};
    Encoded e{};
    std::copy(challenge.begin(), challenge.end(), e.end() - challenge.size());

    return bitcoin_p521_schnorr_equation(r.data(), p.data(), e.data(), s.data()) == 1;
}

bool IsValidSignatureSize(uint8_t key_type, std::span<const unsigned char> sig)
{
    const size_t fixed{FixedSignatureSize(key_type)};
    if (!(key_type & KEY_SHRINCS)) return sig.size() == fixed;
    // The first byte of a SHRINCS signature determines its size.
    return sig.size() > fixed && sig.size() - fixed == shrincs::SignatureSize(sig[fixed]);
}

bool VerifySignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, const uint256& msg)
{
    assert(!pubkey.empty());
    const uint8_t key_type{pubkey[0]};
    assert(IsDefinedKeyType(key_type));
    auto keys{pubkey.subspan(1)};
    assert(keys.size() == KeyDataSize(key_type));
    if (!IsValidSignatureSize(key_type, sig)) return false;

    uint256 component_msg{msg};
    const auto take{[](std::span<const unsigned char>& from, size_t size) {
        const auto ret{from.first(size)};
        from = from.subspan(size);
        return ret;
    }};
    const auto next_msg{[&](std::span<const unsigned char> component_sig) {
        component_msg = (HashWriter{HASHER_COMBINE} << component_msg << component_sig).GetSHA256();
    }};

    // From the lowest bit of the key type to the highest.
    if (key_type & KEY_SECP256K1) {
        const auto component_sig{take(sig, SECP256K1_SIGNATURE_SIZE)};
        if (!XOnlyPubKey{take(keys, SECP256K1_PUBKEY_SIZE)}.VerifySchnorr(component_msg, component_sig)) return false;
        next_msg(component_sig);
    }
    if (key_type & KEY_SECP521R1) {
        const auto component_sig{take(sig, SECP521R1_SIGNATURE_SIZE)};
        if (!VerifySecp521r1(component_sig, take(keys, SECP521R1_PUBKEY_SIZE), component_msg)) return false;
        next_msg(component_sig);
    }
    if (key_type & KEY_SHRINCS) {
        if (!shrincs::Verify(component_msg, sig, SHRINCS_CONTEXT, keys)) return false;
    }
    return true;
}

} // namespace wayscript
