// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/p521.h>

#include <test/data/p521_ecdsa_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <vector>

BOOST_FIXTURE_TEST_SUITE(p521_tests, BasicTestingSetup)

// The vectors come from an implementation with Python integers,
// test/functional/test_framework/crypto/p521.py, and their verdicts were checked
// against OpenSSL by contrib/p2mr/gen_p521_ecdsa_vectors.py.
BOOST_AUTO_TEST_CASE(reference_vectors)
{
    const UniValue vectors{read_json(json_tests::p521_ecdsa_vectors)};
    size_t valid{0}, high_s{0};
    for (const UniValue& vec : vectors.getValues()) {
        const auto pubkey{ParseHex(vec["pubkey"].get_str())};
        const auto msg{ParseHex(vec["msg"].get_str())};
        const auto sig{ParseHex(vec["sig"].get_str())};
        const bool expected{vec["valid"].get_bool()};
        const std::string& comment{vec["comment"].get_str()};
        BOOST_CHECK_MESSAGE(p521::VerifyECDSA(msg, sig, pubkey) == expected, comment);
        BOOST_CHECK_MESSAGE(p521::IsLowS(sig) == vec["low_s"].get_bool(), comment);
        if (!expected) continue;
        ++valid;
        high_s += !p521::IsLowS(sig);
        BOOST_CHECK(p521::IsValidPubKey(pubkey));
        // Every single-bit change of a valid signature is invalid.
        for (size_t pos = 0; pos < sig.size(); ++pos) {
            auto bad{sig};
            bad[pos] ^= 1 << (pos % 8);
            BOOST_CHECK_MESSAGE(!p521::VerifyECDSA(msg, bad, pubkey), comment << ", signature byte " << pos);
        }
        auto other_msg{msg};
        other_msg.push_back(0);
        BOOST_CHECK(!p521::VerifyECDSA(other_msg, sig, pubkey));
        // The other parity of Y is another key.
        auto other_key{pubkey};
        other_key[0] ^= 1;
        BOOST_CHECK(!p521::VerifyECDSA(msg, sig, other_key));
    }
    BOOST_CHECK_GE(valid, 30U);
    BOOST_CHECK_GE(high_s, 10U);
}

BOOST_AUTO_TEST_CASE(low_s)
{
    std::vector<unsigned char> sig(p521::SIGNATURE_SIZE, 0);
    BOOST_CHECK(p521::IsLowS(sig));
    // n / 2 = 0x00ff...3204 is low, n / 2 + 1 is not.
    const auto half_n{ParseHex("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                               "fffd28c343c1df97cb35bfe600a47b84d2e81ddae4dc44ce23d75db7db8f489c"
                               "3204")};
    std::copy(half_n.begin(), half_n.end(), sig.begin() + p521::ELEMENT_SIZE);
    BOOST_CHECK(p521::IsLowS(sig));
    sig.back() = 0x05;
    BOOST_CHECK(!p521::IsLowS(sig));
    BOOST_CHECK(!p521::IsLowS(std::span{sig}.first(131)));
    BOOST_CHECK(!p521::IsLowS({}));
}

BOOST_AUTO_TEST_CASE(pubkey_validity)
{
    std::vector<unsigned char> pubkey(p521::PUBKEY_SIZE, 0);
    pubkey[0] = 0x02;
    // x = 0 is on the curve: b is a square.
    BOOST_CHECK(p521::IsValidPubKey(pubkey));
    pubkey[0] = 0x03;
    BOOST_CHECK(p521::IsValidPubKey(pubkey));
    for (const unsigned char prefix : {0x00, 0x01, 0x04, 0x06, 0x07, 0xff}) {
        pubkey[0] = prefix;
        BOOST_CHECK(!p521::IsValidPubKey(pubkey));
    }
    pubkey[0] = 0x02;
    BOOST_CHECK(!p521::IsValidPubKey(std::span{pubkey}.first(66)));
    BOOST_CHECK(!p521::IsValidPubKey(std::span{pubkey}.subspan(1)));
    BOOST_CHECK(!p521::IsValidPubKey({}));
    // p itself, and anything of 522 bits or more, is not a field element.
    std::vector<unsigned char> p(p521::PUBKEY_SIZE, 0xff);
    p[0] = 0x02;
    p[1] = 0x01;
    BOOST_CHECK(!p521::IsValidPubKey(p));
    pubkey[1] = 0x02;
    BOOST_CHECK(!p521::IsValidPubKey(pubkey));
    // About half of all X coordinates are on the curve.
    size_t on_curve{0};
    for (unsigned i = 0; i < 200; ++i) {
        std::vector<unsigned char> x(p521::PUBKEY_SIZE, 0);
        x[0] = 0x02 + (i & 1);
        x[66] = static_cast<unsigned char>(i);
        x[11] = static_cast<unsigned char>((i * 7) & 0xff);
        on_curve += p521::IsValidPubKey(x);
    }
    BOOST_CHECK_GT(on_curve, 60U);
    BOOST_CHECK_LT(on_curve, 140U);
}

BOOST_AUTO_TEST_SUITE_END()
