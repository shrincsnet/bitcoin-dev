// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>
#include <script/script.h>
#include <util/strencodings.h>
#include <test/util/common.h>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(script_parse_tests)
BOOST_AUTO_TEST_CASE(parse_script)
{
    const std::vector<std::pair<std::string,std::string>> IN_OUT{
        // {IN: script string , OUT: hex string }
        {"", ""},
        {"0", "00"},
        {"1", "51"},
        {"2", "52"},
        {"3", "53"},
        {"4", "54"},
        {"5", "55"},
        {"6", "56"},
        {"7", "57"},
        {"8", "58"},
        {"9", "59"},
        {"10", "5a"},
        {"11", "5b"},
        {"12", "5c"},
        {"13", "5d"},
        {"14", "5e"},
        {"15", "5f"},
        {"16", "60"},
        {"17", "0111"},
        {"-9", "0189"},
        {"0x17", "17"},
        {"'17'", "023137"},
        {"ELSE", "67"},
        {"NOP10", "b9"},
    };
    std::string all_in;
    std::string all_out;
    for (const auto& [in, out] : IN_OUT) {
        BOOST_CHECK_EQUAL(HexStr(ParseScript(in)), out);
        all_in += " " + in + " ";
        all_out += out;
    }
    BOOST_CHECK_EQUAL(HexStr(ParseScript(all_in)), all_out);

    BOOST_CHECK_EXCEPTION(ParseScript("11111111111111111111"), std::runtime_error, HasReason("script parse error: decimal numeric value only allowed in the range -0xFFFFFFFF...0xFFFFFFFF"));
    BOOST_CHECK_EXCEPTION(ParseScript("11111111111"), std::runtime_error, HasReason("script parse error: decimal numeric value only allowed in the range -0xFFFFFFFF...0xFFFFFFFF"));

    // Opcodes above MAX_OPCODE that tapscript defines: OP_CHECKSIGADD (BIP 342) and OP_CHECKSHRINCS* (HashCover).
    BOOST_CHECK_EQUAL(HexStr(ParseScript("OP_CHECKSIGADD CHECKSIGADD")), "baba");
    BOOST_CHECK_EQUAL(HexStr(ParseScript("OP_CHECKSHRINCS OP_CHECKSHRINCSVERIFY OP_CHECKSHRINCSADD")), "d2d3d4");
    BOOST_CHECK_EQUAL(HexStr(ParseScript("CHECKSHRINCS CHECKSHRINCSVERIFY CHECKSHRINCSADD")), "d2d3d4");
    for (const std::string unknown : {"OP_INVALIDOPCODE", "OP_UNKNOWN", "OP_SUCCESS210", "OP_NOP11"}) {
        BOOST_CHECK_EXCEPTION(ParseScript(unknown), std::runtime_error, HasReason("script parse error: unknown opcode"));
    }
}

/** Every opcode name that GetOpName gives (ScriptToAsmStr prints them) parses back to its opcode,
 *  except for the names of pushes, which are written as numbers or data, and of OP_INVALIDOPCODE,
 *  which is not an opcode. */
BOOST_AUTO_TEST_CASE(parse_op_names)
{
    unsigned int parsed{0};
    for (unsigned int op = 0; op <= 0xff; ++op) {
        const opcodetype opcode{static_cast<opcodetype>(op)};
        const std::string name{GetOpName(opcode)};
        if (name == "OP_UNKNOWN") continue;
        if ((opcode < OP_NOP && opcode != OP_RESERVED) || opcode == OP_INVALIDOPCODE) {
            // "0", "-1" and "1" to "16" parse as numbers; OP_PUSHDATA1, 2 and 4 and OP_INVALIDOPCODE not at all.
            if (name.starts_with("OP_")) {
                BOOST_CHECK_EXCEPTION(ParseScript(name), std::runtime_error, HasReason("script parse error: unknown opcode"));
                BOOST_CHECK_EXCEPTION(ParseScript(name.substr(3)), std::runtime_error, HasReason("script parse error: unknown opcode"));
            }
            continue;
        }
        BOOST_CHECK_MESSAGE(ParseScript(name) == CScript{} << opcode, name);
        BOOST_CHECK_MESSAGE(ParseScript(name.substr(3)) == CScript{} << opcode, name);
        ++parsed;
    }
    // OP_RESERVED, OP_NOP to OP_NOP10, OP_CHECKSIGADD and OP_CHECKSHRINCS*.
    BOOST_CHECK_EQUAL(parsed, 1 + (OP_NOP10 - OP_NOP + 1) + 1 + 3);
}
BOOST_AUTO_TEST_SUITE_END()
