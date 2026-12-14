// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <crypto/shrincs.h>
#include <random.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

/**
 * Check that a valid signature is bound to every byte of itself, the key, the
 * message and the context: each of count changes drawn from rng must make
 * verification fail.
 */
void CheckChangesFail(InsecureRandomContext& rng, int count,
                      const Bytes& msg, const Bytes& sig, const Bytes& ctx, const Bytes& pubkey)
{
    // A position in v, favouring the first 32 bytes, which hold a signature's
    // indicator and randomizer and, if it is stateful, its leaf index and counter.
    const auto pick{[&](const Bytes& v) {
        return rng.randrange(rng.randbool() ? std::min<size_t>(v.size(), 32) : v.size());
    }};
    const auto flip_bit{[&](Bytes& v) {
        if (!v.empty()) v[pick(v)] ^= uint8_t(1U << rng.randrange(8));
    }};
    for (int i = 0; i < count; ++i) {
        auto bad_msg{msg};
        auto bad_sig{sig};
        auto bad_ctx{ctx};
        auto bad_pubkey{pubkey};
        switch (rng.randrange(10)) {
        case 0: flip_bit(bad_sig); break;
        case 1: bad_sig[pick(bad_sig)] = uint8_t(rng.randbits<8>()); break;
        case 2: {
            // Exchange two 16-byte nodes counted from the end, such as two
            // authentication path nodes or two chain values.
            const size_t a{bad_sig.size() - 16 * (1 + rng.randrange(bad_sig.size() / 16))};
            const size_t b{bad_sig.size() - 16 * (1 + rng.randrange(bad_sig.size() / 16))};
            if (a != b) std::swap_ranges(bad_sig.begin() + a, bad_sig.begin() + a + 16, bad_sig.begin() + b);
            break;
        }
        case 3: bad_sig.resize(rng.randrange(bad_sig.size())); break;
        case 4: bad_sig.resize(bad_sig.size() + 1 + rng.randrange(32), uint8_t(rng.randbits<8>())); break;
        case 5: flip_bit(bad_pubkey); break;
        case 6: flip_bit(bad_msg); break;
        case 7: flip_bit(bad_ctx); break;
        case 8: {
            // Lengthen or shorten the message or the context by one byte.
            auto& v{rng.randbool() ? bad_msg : bad_ctx};
            if (!v.empty() && rng.randbool()) {
                v.pop_back();
            } else {
                v.push_back(uint8_t(rng.randbits<8>()));
            }
            break;
        }
        case 9: std::swap(bad_msg, bad_ctx); break;
        }
        if (bad_msg == msg && bad_sig == sig && bad_ctx == ctx && bad_pubkey == pubkey) continue;
        assert(!shrincs::Verify(bad_msg, bad_sig, bad_ctx, bad_pubkey));
    }
}

// Parameters and address types of the stateful path, as named in SHRINCS.md.
constexpr size_t N{16};
constexpr unsigned FXMSS_HEIGHT{255};
constexpr unsigned WOTS_C_CHAIN_COUNT{32};
constexpr unsigned WOTS_CHAIN_MAX{15};
constexpr unsigned WOTS_C_CONSTANT_SUM{240};
constexpr uint8_t SF_WOTS_C_HASH{16};
constexpr uint8_t SF_WOTS_C_PK{17};
constexpr uint8_t SF_FXMSS_TREE{18};
constexpr uint8_t SF_WOTS_C_GRIND{22};
constexpr unsigned char ZEROS[48]{};

using Node = std::array<unsigned char, N>;
using Adrs = std::array<unsigned char, 22>;

/** A stateful address: node height, 8-byte node index, type, then three 4-byte words. */
Adrs MakeAdrs(uint8_t height, uint64_t index, uint8_t type, uint32_t word2 = 0, uint32_t word3 = 0)
{
    Adrs adrs{};
    adrs[0] = height;
    WriteBE64(adrs.data() + 1, index);
    adrs[9] = type;
    WriteBE32(adrs.data() + 14, word2);
    WriteBE32(adrs.data() + 18, word3);
    return adrs;
}

/** The first N bytes of a SHA-256 hash. */
Node Truncated(CSHA256& hasher)
{
    unsigned char out[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(out);
    Node node;
    std::copy_n(out, N, node.begin());
    return node;
}

/** F, H and T_sf: sha256(pk_seed || zeros(48) || ADRS || input)[:16]. */
Node Tweaked(const Node& pk_seed, const Adrs& adrs, std::span<const unsigned char> input)
{
    CSHA256 hasher;
    hasher.Write(pk_seed.data(), N).Write(ZEROS, sizeof(ZEROS));
    hasher.Write(adrs.data(), adrs.size()).Write(input.data(), input.size());
    return Truncated(hasher);
}

/** H_grind: sha256(pk_seed || zeros(48) || ADRS[:10] || digest || zeros(8) || counter)[:16]. */
Node Grind(const Node& pk_seed, uint8_t height, uint64_t index, std::span<const unsigned char> digest, uint16_t counter)
{
    const Adrs adrs{MakeAdrs(height, index, SF_WOTS_C_GRIND)};
    unsigned char counter_bytes[2];
    WriteBE16(counter_bytes, counter);
    CSHA256 hasher;
    hasher.Write(pk_seed.data(), N).Write(ZEROS, sizeof(ZEROS)).Write(adrs.data(), 10);
    hasher.Write(digest.data(), digest.size()).Write(ZEROS, 8).Write(counter_bytes, sizeof(counter_bytes));
    return Truncated(hasher);
}

} // namespace

FUZZ_TARGET(shrincs_verify)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const auto pubkey{ConsumeRandomLengthByteVector(provider, shrincs::PUBKEY_SIZE + 1)};
    const auto msg{ConsumeRandomLengthByteVector(provider, 256)};
    const auto ctx{ConsumeRandomLengthByteVector(provider, shrincs::CONTEXT_SIZE_MAX + 1)};
    const auto sig{ConsumeRandomLengthByteVector(provider, shrincs::SIGNATURE_SIZE_MAX + 1)};

    if (!shrincs::Verify(msg, sig, ctx, pubkey)) return;

    // Only well-formed input can verify.
    assert(pubkey.size() == shrincs::PUBKEY_SIZE);
    assert(ctx.size() <= shrincs::CONTEXT_SIZE_MAX);
    assert(!sig.empty() && sig.size() == shrincs::SignatureSize(sig[0]));

    // Seed the changes with a hash of the rest of the input. Any change libFuzzer
    // makes to the rest leaves the signature valid and tries new changes.
    const auto rest{provider.ConsumeRemainingBytes<unsigned char>()};
    unsigned char rest_hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(rest.data(), rest.size()).Finalize(rest_hash);
    InsecureRandomContext rng{ReadLE64(rest_hash)};
    CheckChangesFail(rng, 32, msg, sig, ctx, pubkey);
}

// Sign as the holder of a crafted key: an FXMSS tree with one WOTS+C leaf at a
// chosen depth and index, and chosen sibling nodes. The hashes are written from
// the specification, not by calling the verifier. Verify must accept the
// signature exactly when the index lies inside the tree and the digits sum to
// 240, even though in every other case the rest of the signature is consistent
// with the key. Valid signatures then go through the same changes as above.
FUZZ_TARGET(shrincs_verify_stateful)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    Node pk_seed;
    const auto pk_seed_bytes{ConsumeFixedLengthByteVector(provider, N)};
    std::copy_n(pk_seed_bytes.begin(), N, pk_seed.begin());
    const auto sl_root{ConsumeFixedLengthByteVector(provider, N)};
    const auto randomizer{ConsumeFixedLengthByteVector(provider, N)};
    const auto seed{ConsumeFixedLengthByteVector(provider, N)};
    const unsigned depth{provider.ConsumeIntegralInRange<unsigned>(1, FXMSS_HEIGHT)};
    const uint8_t height{static_cast<uint8_t>(FXMSS_HEIGHT - depth)};
    const size_t index_size{(std::min(depth, 64U) + 7) / 8};
    const uint64_t index_max{index_size == 8 ? ~uint64_t{0} : (uint64_t{1} << (8 * index_size)) - 1};
    const uint64_t index{provider.ConsumeIntegralInRange<uint64_t>(0, index_max)};
    const bool index_in_tree{depth >= 64 || index < (uint64_t{1} << depth)};
    const bool grind{provider.ConsumeBool()};
    uint16_t counter{provider.ConsumeIntegral<uint16_t>()};
    InsecureRandomContext rng{provider.ConsumeIntegral<uint64_t>()};
    const auto ctx{ConsumeRandomLengthByteVector(provider, shrincs::CONTEXT_SIZE_MAX)};
    const auto msg{provider.ConsumeRemainingBytes<unsigned char>()};

    // Chain secrets (kind 0) and sibling nodes (kind 1), expanded from the seed.
    const auto expand{[&](uint8_t kind, unsigned i) {
        unsigned char tag[5]{kind};
        WriteBE32(tag + 1, i);
        CSHA256 hasher;
        hasher.Write(seed.data(), seed.size()).Write(tag, sizeof(tag));
        return Truncated(hasher);
    }};

    // Every step of every chain, and the leaf over the chain tips.
    std::vector<std::array<Node, WOTS_CHAIN_MAX + 1>> chains(WOTS_C_CHAIN_COUNT);
    Bytes tips;
    for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        chains[i][0] = expand(0, i);
        for (unsigned j = 0; j < WOTS_CHAIN_MAX; ++j) {
            chains[i][j + 1] = Tweaked(pk_seed, MakeAdrs(height, index, SF_WOTS_C_HASH, i, j), chains[i][j]);
        }
        tips.insert(tips.end(), chains[i][WOTS_CHAIN_MAX].begin(), chains[i][WOTS_CHAIN_MAX].end());
    }
    Node node{Tweaked(pk_seed, MakeAdrs(height, index, SF_WOTS_C_PK), tips)};

    // The path to the root.
    Bytes auth;
    for (unsigned level = 0; level < depth; ++level) {
        const uint64_t ancestor{level >= 64 ? 0 : index >> level};
        const Node sibling{expand(1, level)};
        auth.insert(auth.end(), sibling.begin(), sibling.end());
        unsigned char children[2 * N];
        std::copy(node.begin(), node.end(), children + (ancestor % 2 == 0 ? 0 : N));
        std::copy(sibling.begin(), sibling.end(), children + (ancestor % 2 == 0 ? N : 0));
        const Adrs parent{MakeAdrs(static_cast<uint8_t>(height + level + 1), ancestor >> 1, SF_FXMSS_TREE)};
        node = Tweaked(pk_seed, parent, children);
    }
    const Node sf_root{node};
    Bytes pubkey{pk_seed.begin(), pk_seed.end()};
    pubkey.insert(pubkey.end(), sl_root.begin(), sl_root.end());
    pubkey.insert(pubkey.end(), sf_root.begin(), sf_root.end());

    // H_msg_sf over the bound message 0x00 || len(ctx) || ctx || sl_root || msg.
    unsigned char leaf[9];
    leaf[0] = height;
    WriteBE64(leaf + 1, index);
    const unsigned char ctx_prefix[2]{0, static_cast<unsigned char>(ctx.size())};
    unsigned char inner[CSHA256::OUTPUT_SIZE];
    CSHA256 inner_hasher;
    inner_hasher.Write(randomizer.data(), N).Write(pk_seed.data(), N);
    inner_hasher.Write(sf_root.data(), N).Write(leaf, sizeof(leaf));
    inner_hasher.Write(ctx_prefix, sizeof(ctx_prefix)).Write(ctx.data(), ctx.size());
    inner_hasher.Write(sl_root.data(), N).Write(msg.data(), msg.size()).Finalize(inner);
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256 outer_hasher;
    outer_hasher.Write(randomizer.data(), N).Write(pk_seed.data(), N);
    outer_hasher.Write(inner, sizeof(inner)).Write(leaf, sizeof(leaf)).Finalize(digest);

    // The digits are the nibbles of H_grind, most significant first. The counter
    // is the first one from the chosen start whose digits sum to 240, or the
    // chosen one as it is.
    std::array<uint8_t, WOTS_C_CHAIN_COUNT> digits;
    const auto digit_sum{[&] {
        const Node hashed{Grind(pk_seed, height, index, digest, counter)};
        unsigned sum{0};
        for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
            digits[i] = i % 2 == 0 ? hashed[i / 2] >> 4 : hashed[i / 2] & 0x0f;
            sum += digits[i];
        }
        return sum;
    }};
    bool sum_ok{digit_sum() == WOTS_C_CONSTANT_SUM};
    for (unsigned tries = 0; grind && !sum_ok && tries < 0xffff; ++tries) {
        counter = static_cast<uint16_t>(counter + 1);
        sum_ok = digit_sum() == WOTS_C_CONSTANT_SUM;
    }

    // indicator || randomizer || leaf index || counter || chain values || path.
    Bytes sig{height};
    sig.insert(sig.end(), randomizer.begin(), randomizer.end());
    for (size_t i = 0; i < index_size; ++i) {
        sig.push_back(uint8_t(index >> (8 * (index_size - 1 - i))));
    }
    sig.push_back(uint8_t(counter >> 8));
    sig.push_back(uint8_t(counter));
    for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        sig.insert(sig.end(), chains[i][digits[i]].begin(), chains[i][digits[i]].end());
    }
    sig.insert(sig.end(), auth.begin(), auth.end());
    assert(sig.size() == shrincs::SignatureSize(height));

    const bool valid{index_in_tree && sum_ok};
    assert(shrincs::Verify(msg, sig, ctx, pubkey) == valid);
    if (valid) CheckChangesFail(rng, 8, msg, sig, ctx, pubkey);
}
