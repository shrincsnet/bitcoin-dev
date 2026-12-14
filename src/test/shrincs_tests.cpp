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
#include <iterator>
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

// A stateless signature is the indicator, a 16-byte randomizer and ten FORS
// trees of 224 bytes each: the revealed 16-byte preimage, then thirteen
// 16-byte siblings. The sampled changes in reference_vectors touch different
// bytes of the first and last sibling of each tree. Here the same bit of the
// same byte changes in the preimage, the first sibling and the last sibling of
// every tree, in a signature where that bit is set.
BOOST_AUTO_TEST_CASE(fors_sibling_bits)
{
    constexpr size_t FORS_TREES{10}, TREE_SIZE{16 * 14}, FORS_START{1 + 16};
    constexpr size_t BYTE_IN_NODE{7};
    constexpr size_t NODES[]{0, 1, 13}; // preimage, first sibling, last sibling
    bool cleared[FORS_TREES][std::size(NODES)]{};
    const UniValue vectors{read_json(json_tests::shrincs_vectors)};
    for (const UniValue& vec : vectors.getValues()) {
        if (!vec["valid"].get_bool()) continue;
        const auto pubkey{ParseHex(vec["pubkey"].get_str())};
        const auto msg{ParseHex(vec["msg"].get_str())};
        const auto ctx{ParseHex(vec["ctx"].get_str())};
        const auto sig{ParseHex(vec["sig"].get_str())};
        if (sig.size() != shrincs::STATELESS_SIGNATURE_SIZE) continue;
        for (size_t tree = 0; tree < FORS_TREES; ++tree) {
            for (size_t i = 0; i < std::size(NODES); ++i) {
                const size_t pos{FORS_START + tree * TREE_SIZE + NODES[i] * 16 + BYTE_IN_NODE};
                auto bad{sig};
                bad[pos] ^= 0x80;
                cleared[tree][i] |= (sig[pos] & 0x80) != 0;
                BOOST_CHECK_MESSAGE(!shrincs::Verify(msg, bad, ctx, pubkey), vec["comment"].get_str() << ", FORS tree " << tree << ", node " << NODES[i]);
            }
        }
    }
    // The stateless signatures include one with the bit set at every position.
    for (size_t tree = 0; tree < FORS_TREES; ++tree) {
        for (size_t i = 0; i < std::size(NODES); ++i) BOOST_CHECK_MESSAGE(cleared[tree][i], "FORS tree " << tree << ", node " << NODES[i]);
    }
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

// A stateful signature ends with one 16-byte sibling for each level of the tree,
// the one next to the leaf first. Exchanging two neighbours, or reversing all of
// them, leaves the same values in the same signature size, but the hashes
// along the path change, so the signature must stop verifying.
BOOST_AUTO_TEST_CASE(stateful_sibling_order)
{
    constexpr size_t NODE{16};
    const UniValue vectors{read_json(json_tests::shrincs_vectors)};
    size_t exchanged{0}, reversed{0};
    for (const UniValue& vec : vectors.getValues()) {
        if (!vec["valid"].get_bool()) continue;
        const auto pubkey{ParseHex(vec["pubkey"].get_str())};
        const auto msg{ParseHex(vec["msg"].get_str())};
        const auto ctx{ParseHex(vec["ctx"].get_str())};
        const auto sig{ParseHex(vec["sig"].get_str())};
        if (sig[0] == shrincs::STATELESS_INDICATOR) continue;
        BOOST_REQUIRE(shrincs::Verify(msg, sig, ctx, pubkey));
        const size_t depth{size_t{shrincs::STATELESS_INDICATOR} - sig[0]};
        const size_t first{sig.size() - depth * NODE};
        for (size_t i = 0; i + 1 < depth; ++i) {
            auto bad{sig};
            const auto at{bad.begin() + first + i * NODE};
            if (std::equal(at, at + NODE, at + NODE)) continue;
            std::swap_ranges(at, at + NODE, at + NODE);
            BOOST_CHECK_MESSAGE(!shrincs::Verify(msg, bad, ctx, pubkey), vec["comment"].get_str() << ", siblings " << i << " and " << i + 1);
            ++exchanged;
        }
        auto bad{sig};
        for (size_t i = 0; i < depth / 2; ++i) {
            std::swap_ranges(bad.begin() + first + i * NODE, bad.begin() + first + (i + 1) * NODE, bad.begin() + first + (depth - 1 - i) * NODE);
        }
        if (bad != sig) {
            BOOST_CHECK_MESSAGE(!shrincs::Verify(msg, bad, ctx, pubkey), vec["comment"].get_str() << ", siblings reversed");
            ++reversed;
        }
    }
    BOOST_CHECK_GE(exchanged, 100U);
    BOOST_CHECK_GE(reversed, 10U);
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

// The hypertree of a stateless signature has five layers. Each ends with nine
// 16-byte siblings, the one next to the leaf first. Exchanging two neighbours,
// or reversing all nine, in one layer leaves the same values in the same
// signature size, but the hashes along the path change, so the signature must
// stop verifying.
BOOST_AUTO_TEST_CASE(stateless_sibling_order)
{
    constexpr size_t NODE{16}, LAYERS{5}, HEIGHT{9}, LAYER_SIZE{35 * NODE + HEIGHT * NODE};
    const UniValue vectors{read_json(json_tests::shrincs_vectors)};
    size_t exchanged{0}, reversed{0};
    for (const UniValue& vec : vectors.getValues()) {
        if (!vec["valid"].get_bool()) continue;
        const auto pubkey{ParseHex(vec["pubkey"].get_str())};
        const auto msg{ParseHex(vec["msg"].get_str())};
        const auto ctx{ParseHex(vec["ctx"].get_str())};
        const auto sig{ParseHex(vec["sig"].get_str())};
        if (sig[0] != shrincs::STATELESS_INDICATOR) continue;
        BOOST_REQUIRE(shrincs::Verify(msg, sig, ctx, pubkey));
        for (size_t layer = 0; layer < LAYERS; ++layer) {
            // The hypertree is the end of the signature, and the siblings the end of each layer.
            const size_t first{sig.size() - (LAYERS - layer) * LAYER_SIZE + 35 * NODE};
            for (size_t i = 0; i + 1 < HEIGHT; ++i) {
                auto bad{sig};
                const auto at{bad.begin() + first + i * NODE};
                if (std::equal(at, at + NODE, at + NODE)) continue;
                std::swap_ranges(at, at + NODE, at + NODE);
                BOOST_CHECK_MESSAGE(!shrincs::Verify(msg, bad, ctx, pubkey), vec["comment"].get_str() << ", layer " << layer << ", siblings " << i << " and " << i + 1);
                ++exchanged;
            }
            auto bad{sig};
            for (size_t i = 0; i < HEIGHT / 2; ++i) {
                std::swap_ranges(bad.begin() + first + i * NODE, bad.begin() + first + (i + 1) * NODE, bad.begin() + first + (HEIGHT - 1 - i) * NODE);
            }
            if (bad != sig) {
                BOOST_CHECK_MESSAGE(!shrincs::Verify(msg, bad, ctx, pubkey), vec["comment"].get_str() << ", layer " << layer << ", siblings reversed");
                ++reversed;
            }
        }
    }
    BOOST_CHECK_GE(exchanged, 100U);
    BOOST_CHECK_GE(reversed, 10U);
}

BOOST_AUTO_TEST_SUITE_END()
