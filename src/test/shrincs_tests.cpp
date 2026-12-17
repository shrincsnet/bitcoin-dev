// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/shrincs.h>

#include <test/data/shrincs_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(shrincs_tests, BasicTestingSetup)

// The vectors come from the reference implementation of the specification,
// test/functional/test_framework/crypto/shrincs.py. They cover both shapes of
// the stateful tree, leaf depths on both sides of the 64-bit leaf index, the
// stateless fallback, and messages and contexts of several sizes.
BOOST_AUTO_TEST_CASE(reference_vectors)
{
    const UniValue vectors{read_json(json_tests::shrincs_vectors)};
    size_t valid{0}, stateless{0};
    for (const UniValue& vec : vectors.getValues()) {
        const auto pubkey{ParseHex(vec["pubkey"].get_str())};
        const auto msg{ParseHex(vec["msg"].get_str())};
        const auto ctx{ParseHex(vec["ctx"].get_str())};
        const auto sig{ParseHex(vec["sig"].get_str())};
        const bool expected{vec["valid"].get_bool()};
        BOOST_CHECK_MESSAGE(shrincs::Verify(msg, sig, ctx, pubkey) == expected, vec["comment"].get_str());
        if (!expected) continue;
        ++valid;
        stateless += sig.size() == shrincs::STATELESS_SIGNATURE_SIZE;
        BOOST_CHECK(sig.size() == shrincs::STATELESS_SIGNATURE_SIZE ||
                    (sig.size() >= shrincs::STATEFUL_SIGNATURE_SIZE_MIN && sig.size() <= shrincs::STATEFUL_SIGNATURE_SIZE_MAX));

        // A valid signature stops verifying when any part of it, the key, the
        // message or the context changes. Flipping every byte of a stateless
        // signature is slow, so sample those.
        const size_t step{sig.size() == shrincs::STATELESS_SIGNATURE_SIZE ? size_t{97} : size_t{7}};
        for (size_t pos = 0; pos < sig.size(); pos += (pos < 32 ? 1 : step)) {
            auto bad{sig};
            bad[pos] ^= 1 << (pos % 8);
            BOOST_CHECK_MESSAGE(!shrincs::Verify(msg, bad, ctx, pubkey), vec["comment"].get_str() << ", signature byte " << pos);
        }
        for (size_t pos = 0; pos < pubkey.size(); ++pos) {
            auto bad{pubkey};
            bad[pos] ^= 0x80;
            BOOST_CHECK(!shrincs::Verify(msg, sig, ctx, bad));
        }
        for (const size_t cut : {size_t{1}, size_t{16}, sig.size() - 1, sig.size()}) {
            BOOST_CHECK(!shrincs::Verify(msg, std::span{sig}.first(sig.size() - cut), ctx, pubkey));
        }
        auto longer{sig};
        longer.push_back(0);
        BOOST_CHECK(!shrincs::Verify(msg, longer, ctx, pubkey));
        longer.resize(sig.size() + 16);
        BOOST_CHECK(!shrincs::Verify(msg, longer, ctx, pubkey));
        auto other_msg{msg};
        other_msg.push_back(0);
        BOOST_CHECK(!shrincs::Verify(other_msg, sig, ctx, pubkey));
        auto other_ctx{ctx};
        if (other_ctx.size() < shrincs::CONTEXT_SIZE_MAX) {
            other_ctx.push_back(0);
        } else {
            other_ctx.back() ^= 1;
        }
        BOOST_CHECK(!shrincs::Verify(msg, sig, other_ctx, pubkey));
        BOOST_CHECK(!shrincs::Verify(msg, sig, ctx, std::span{pubkey}.first(47)));
    }
    BOOST_CHECK_GE(valid, 25U);
    BOOST_CHECK_GE(stateless, 2U);
}

// Sizes from the reference implementation (shrincs-bip 5a6878a), on both sides of
// each change in the width of the leaf index (8, 16, 64 bits) and at the ends.
BOOST_AUTO_TEST_CASE(signature_size)
{
    const std::pair<uint8_t, size_t> sizes[]{
        {255, 5777}, {254, 548}, {247, 660}, {246, 677}, {239, 789}, {238, 806},
        {191, 1563}, {190, 1579}, {1, 4603}, {0, 4619}};
    for (const auto& [indicator, size] : sizes) BOOST_CHECK_EQUAL(shrincs::SignatureSize(indicator), size);
    const UniValue vectors{read_json(json_tests::shrincs_vectors)};
    for (const UniValue& vec : vectors.getValues()) {
        if (!vec["valid"].get_bool()) continue;
        const auto sig{ParseHex(vec["sig"].get_str())};
        BOOST_CHECK_EQUAL(shrincs::SignatureSize(sig[0]), sig.size());
    }
}

BOOST_AUTO_TEST_CASE(malformed_input)
{
    const std::vector<unsigned char> pubkey(shrincs::PUBKEY_SIZE, 0x42);
    const std::vector<unsigned char> msg(32, 0x01);
    // Every size up to past the largest signature, for every kind of indicator byte.
    for (const unsigned char indicator : {0x00, 0x01, 0x7f, 0xbf, 0xc0, 0xfd, 0xfe, 0xff}) {
        for (size_t size = 0; size <= shrincs::SIGNATURE_SIZE_MAX + 20; size += (size < 700 ? 1 : 13)) {
            std::vector<unsigned char> sig(size, 0);
            if (size > 0) sig[0] = indicator;
            BOOST_CHECK(!shrincs::Verify(msg, sig, {}, pubkey));
        }
    }
    // A context that is too long is rejected.
    BOOST_CHECK(!shrincs::Verify(msg, std::vector<unsigned char>(548), std::vector<unsigned char>(256), pubkey));
}

// Signatures whose recomputed root shares its first bytes with the root in the key,
// so that only a comparison of the whole root rejects them (FND-056076). Each is a
// valid vector with its last 16 bytes, the sibling of the top Merkle node, replaced:
// the verifier then reaches the root comparison as before, with another root. The
// replacements were ground with the reference implementation until that root shares
// its first 3 bytes with sf_root (stateful) or sl_root (stateless).
BOOST_AUTO_TEST_CASE(root_near_miss)
{
    const std::vector<std::pair<std::string, std::string>> near_misses{
        // Root 6ebc48a830c3ca2c5f25a3d8d3d258fa, sf_root 6ebc480765abd505e4043121c3cfad05.
        {"unbalanced depth 4, stateful, counter 0: 32-byte message, empty context, 548 bytes", "6e6561722d6d69737300000000fc1042"},
        // Root 19307ef808dec5d0e8f8f1ba783a3175, sl_root 19307e3ddc774fd969c1bb912c879d79.
        {"unbalanced depth 4, stateless, counter None: 32-byte message, empty context, 5777 bytes", "6e6561722d6d69737300000000d26ef6"},
    };
    const UniValue vectors{read_json(json_tests::shrincs_vectors)};
    size_t found{0};
    for (const UniValue& vec : vectors.getValues()) {
        for (const auto& [comment, sibling] : near_misses) {
            if (vec["comment"].get_str() != comment) continue;
            ++found;
            const auto pubkey{ParseHex(vec["pubkey"].get_str())};
            const auto msg{ParseHex(vec["msg"].get_str())};
            const auto ctx{ParseHex(vec["ctx"].get_str())};
            auto sig{ParseHex(vec["sig"].get_str())};
            BOOST_REQUIRE(shrincs::Verify(msg, sig, ctx, pubkey));
            const auto replacement{ParseHex(sibling)};
            BOOST_REQUIRE_EQUAL(replacement.size(), 16U);
            std::ranges::copy(replacement, sig.end() - replacement.size());
            BOOST_CHECK_MESSAGE(!shrincs::Verify(msg, sig, ctx, pubkey), comment);
        }
    }
    BOOST_CHECK_EQUAL(found, near_misses.size());
}

BOOST_AUTO_TEST_SUITE_END()
