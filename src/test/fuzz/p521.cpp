// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/p521.h>

#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

using namespace util::hex_literals;

namespace {

using Element = std::array<uint8_t, p521::ELEMENT_SIZE>;

/** The field prime, 2^521 - 1. */
constexpr Element FIELD_PRIME{"01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"_hex_u8};
/** The order of the group. */
constexpr Element GROUP_ORDER{"01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"_hex_u8};

/** a + b modulo 2^528, both big endian. */
Element Add(Element a, std::span<const uint8_t, p521::ELEMENT_SIZE> b)
{
    unsigned carry{0};
    for (size_t i{a.size()}; i-- > 0;) {
        carry += a[i] + b[i];
        a[i] = static_cast<uint8_t>(carry);
        carry >>= 8;
    }
    return a;
}

/** An element of any value, or one within 128 of 0, the field prime or the group order. */
Element ConsumeElement(FuzzedDataProvider& provider)
{
    Element base{};
    switch (provider.ConsumeIntegralInRange<uint8_t>(0, 3)) {
    case 0: {
        const auto bytes{ConsumeFixedLengthByteVector(provider, p521::ELEMENT_SIZE)};
        std::ranges::copy(bytes, base.begin());
        return base;
    }
    case 1: break;
    case 2: base = FIELD_PRIME; break;
    case 3: base = GROUP_ORDER; break;
    }
    const auto offset{provider.ConsumeIntegral<int8_t>()};
    Element addend;
    addend.fill(offset < 0 ? 0xff : 0x00);
    addend.back() = static_cast<uint8_t>(offset);
    return Add(base, addend);
}

} // namespace

FUZZ_TARGET(p521_schnorr)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    const Element key{ConsumeElement(provider)};
    const Element r{ConsumeElement(provider)};
    const Element s{ConsumeElement(provider)};
    std::vector<uint8_t> pubkey{key.begin(), key.end()};
    std::vector<uint8_t> sig{r.begin(), r.end()};
    sig.insert(sig.end(), s.begin(), s.end());
    if (provider.ConsumeBool()) pubkey.resize(provider.ConsumeIntegralInRange<size_t>(0, 2 * p521::PUBKEY_SIZE));
    if (provider.ConsumeBool()) sig.resize(provider.ConsumeIntegralInRange<size_t>(0, 2 * p521::SIGNATURE_SIZE));
    auto message{provider.ConsumeRemainingBytes<uint8_t>()};

    const bool valid_pubkey{p521::IsValidPubKey(pubkey)};
    if (valid_pubkey) {
        assert(pubkey.size() == p521::PUBKEY_SIZE);
        assert(std::ranges::lexicographical_compare(pubkey, FIELD_PRIME));
    }

    if (!p521::VerifySchnorr(message, sig, pubkey)) return;

    // Only canonical encodings are valid, and r is the X coordinate of a point.
    assert(valid_pubkey);
    assert(sig.size() == p521::SIGNATURE_SIZE);
    assert(p521::IsValidPubKey(r));
    assert(std::ranges::lexicographical_compare(s, GROUP_ORDER));

    // The signature is not malleable by adding the group order to s.
    auto other_sig{sig};
    std::ranges::copy(Add(s, GROUP_ORDER), other_sig.begin() + p521::ELEMENT_SIZE);
    assert(!p521::VerifySchnorr(message, other_sig, pubkey));

    // It commits to r and to the message.
    other_sig = sig;
    other_sig[p521::ELEMENT_SIZE - 1] ^= 1;
    assert(!p521::VerifySchnorr(message, other_sig, pubkey));
    message.push_back(0);
    assert(!p521::VerifySchnorr(message, sig, pubkey));
}
