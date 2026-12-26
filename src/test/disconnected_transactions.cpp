// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
#include <boost/test/unit_test.hpp>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <core_memusage.h>
#include <kernel/disconnected_transactions.h>
#include <policy/policy.h>
#include <script/script.h>
#include <test/util/setup_common.h>

#include <map>

BOOST_AUTO_TEST_SUITE(disconnected_transactions)

//! Tests that DisconnectedBlockTransactions limits its own memory properly
BOOST_FIXTURE_TEST_CASE(disconnectpool_memory_limits, TestChain100Setup)
{
    // Use the coinbase transactions from TestChain100Setup. It doesn't matter whether these
    // transactions would realistically be in a block together, they just need distinct txids and
    // uniform size for this test to work.
    std::vector<CTransactionRef> block_vtx(m_coinbase_txns);
    BOOST_CHECK_EQUAL(block_vtx.size(), 100);

    // Roughly estimate sizes to sanity check that DisconnectedBlockTransactions::DynamicMemoryUsage
    // is within an expected range.

    // Overhead for the hashmap depends on number of buckets
    std::unordered_map<Txid, CTransaction*, SaltedTxidHasher> temp_map;
    temp_map.reserve(1);
    const size_t MAP_1{memusage::DynamicUsage(temp_map)};
    temp_map.reserve(100);
    const size_t MAP_100{memusage::DynamicUsage(temp_map)};

    const size_t TX_USAGE{RecursiveDynamicUsage(block_vtx.front())};
    for (const auto& tx : block_vtx)
        BOOST_CHECK_EQUAL(RecursiveDynamicUsage(tx), TX_USAGE);

    // Our overall formula is unordered map overhead + usage per entry.
    // Implementations may vary, but we're trying to guess the usage of data structures.
    const size_t ENTRY_USAGE_ESTIMATE{
        TX_USAGE
        // list entry: 2 pointers (next pointer and prev pointer) + element itself
        + memusage::MallocUsage((2 * sizeof(void*)) + sizeof(decltype(block_vtx)::value_type))
        // unordered map: 1 pointer for the hashtable + key and value
        + memusage::MallocUsage(sizeof(void*) + sizeof(decltype(temp_map)::key_type)
                                + sizeof(decltype(temp_map)::value_type))};

    // DisconnectedBlockTransactions that's just big enough for 1 transaction.
    {
        DisconnectedBlockTransactions disconnectpool{MAP_1 + ENTRY_USAGE_ESTIMATE};
        // Add just 2 (and not all 100) transactions to keep the unordered map's hashtable overhead
        // to a minimum and avoid all (instead of all but 1) transactions getting evicted.
        std::vector<CTransactionRef> two_txns({block_vtx.at(0), block_vtx.at(1)});
        auto evicted_txns{disconnectpool.AddTransactionsFromBlock(two_txns)};
        BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= MAP_1 + ENTRY_USAGE_ESTIMATE);

        // Only 1 transaction can be kept
        BOOST_CHECK_EQUAL(1, evicted_txns.size());
        // Transactions are added from back to front and eviction is FIFO.
        BOOST_CHECK_EQUAL(block_vtx.at(1), evicted_txns.front());

        disconnectpool.clear();
    }

    // DisconnectedBlockTransactions with a comfortable maximum memory usage so that nothing is evicted.
    // Record usage so we can check size limiting in the next test.
    size_t usage_full{0};
    {
        const size_t USAGE_100_OVERESTIMATE{MAP_100 + ENTRY_USAGE_ESTIMATE * 100};
        DisconnectedBlockTransactions disconnectpool{USAGE_100_OVERESTIMATE};
        auto evicted_txns{disconnectpool.AddTransactionsFromBlock(block_vtx)};
        BOOST_CHECK_EQUAL(evicted_txns.size(), 0);
        BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= USAGE_100_OVERESTIMATE);

        usage_full = disconnectpool.DynamicMemoryUsage();

        disconnectpool.clear();
    }

    // DisconnectedBlockTransactions that's just a little too small for all of the transactions.
    {
        const size_t MAX_MEMUSAGE_99{usage_full - sizeof(void*)};
        DisconnectedBlockTransactions disconnectpool{MAX_MEMUSAGE_99};
        auto evicted_txns{disconnectpool.AddTransactionsFromBlock(block_vtx)};
        BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= MAX_MEMUSAGE_99);

        // Only 1 transaction needed to be evicted
        BOOST_CHECK_EQUAL(1, evicted_txns.size());

        // Transactions are added from back to front and eviction is FIFO.
        // The last transaction of block_vtx should be the first to be evicted.
        BOOST_CHECK_EQUAL(block_vtx.back(), evicted_txns.front());

        disconnectpool.clear();
    }
}

//! A reorg of ten full blocks of post-quantum spends must not evict any of their transactions.
//! A P2MR spend signed with SHRINCS is about 5,777 bytes, nearly all of it witness, so a full
//! block holds about 4 MB of transaction data and the pool must be sized for that.
BOOST_FIXTURE_TEST_CASE(disconnectpool_pqc_blocks, BasicTestingSetup)
{
    constexpr size_t PQC_TX_SIZE{5777};
    constexpr int NUM_BLOCKS{10};
    constexpr int OLD_TIP_HEIGHT{1000};

    // Witness of a script-path spend: signature, leaf script, control block. The signature is
    // sized so that the whole transaction serializes to PQC_TX_SIZE bytes.
    auto make_tx = [](uint32_t n, size_t sig_size) {
        CMutableTransaction mtx;
        mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), n});
        mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(sig_size, 0x01),
                                          std::vector<unsigned char>(40, 0x02),
                                          std::vector<unsigned char>(33, 0x03)};
        mtx.vout.emplace_back(1000, CScript() << OP_1 << std::vector<unsigned char>(32, 0x04));
        return mtx;
    };
    const size_t base_size{GetSerializeSize(TX_WITH_WITNESS(make_tx(0, 0)))};
    // A 5,700-byte element has a 3-byte length prefix instead of the empty element's 1 byte.
    const size_t sig_size{PQC_TX_SIZE - base_size - 2};
    BOOST_REQUIRE_EQUAL(GetSerializeSize(TX_WITH_WITNESS(make_tx(0, sig_size))), PQC_TX_SIZE);

    // blocks[0] is the old tip (height OLD_TIP_HEIGHT), blocks[i] is at height OLD_TIP_HEIGHT - i.
    std::vector<std::vector<CTransactionRef>> blocks(NUM_BLOCKS);
    std::map<Txid, int> height_of;
    uint32_t n{0};
    for (int b = 0; b < NUM_BLOCKS; ++b) {
        int64_t weight{0};
        while (true) {
            CTransactionRef tx{MakeTransactionRef(make_tx(n, sig_size))};
            if (weight + GetTransactionWeight(*tx) > MAX_BLOCK_WEIGHT - DEFAULT_BLOCK_RESERVED_WEIGHT) break;
            weight += GetTransactionWeight(*tx);
            height_of.emplace(tx->GetHash(), OLD_TIP_HEIGHT - b);
            blocks[b].push_back(std::move(tx));
            ++n;
        }
    }

    // DisconnectTip adds blocks in descending height order, the old tip first.
    DisconnectedBlockTransactions disconnectpool{MAX_DISCONNECTED_TX_POOL_BYTES};
    size_t total{0};
    std::map<int, size_t> evicted_by_height;
    for (int b = 0; b < NUM_BLOCKS; ++b) {
        total += blocks[b].size();
        for (const auto& tx : disconnectpool.AddTransactionsFromBlock(blocks[b])) {
            ++evicted_by_height[height_of.at(tx->GetHash())];
        }
        BOOST_TEST_MESSAGE("block " << b << " (" << blocks[b].size() << " txs): pool usage "
                           << disconnectpool.DynamicMemoryUsage() << " bytes");
    }
    for (const auto& [height, count] : evicted_by_height) {
        BOOST_TEST_MESSAGE("evicted " << count << " transactions of height " << height);
    }
    BOOST_CHECK(evicted_by_height.empty());
    BOOST_CHECK_EQUAL(disconnectpool.size(), total);
    BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= MAX_DISCONNECTED_TX_POOL_BYTES);

    disconnectpool.clear();
}

BOOST_AUTO_TEST_SUITE_END()
