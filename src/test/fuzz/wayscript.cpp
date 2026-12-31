// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/shrincs.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/wayscript.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <span>
#include <vector>

using valtype = std::vector<unsigned char>;

namespace {

/** A signature is valid if its first byte is odd. */
class OddSignatureChecker : public BaseSignatureChecker
{
public:
    bool CheckWayscriptSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, ScriptExecutionData&, ScriptError* serror) const override
    {
        assert(wayscript::IsDefinedKeyType(pubkey[0]) && pubkey.size() - 1 == wayscript::KeyDataSize(pubkey[0]));
        if (sig[0] & 1) return true;
        if (serror) *serror = SCRIPT_ERR_WAYSCRIPT_SIG;
        return false;
    }
};

} // namespace

FUZZ_TARGET(wayscript_verify)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const uint8_t key_type{provider.PickValueInArray<uint8_t>({0x01, 0x02, 0x03, 0x40, 0x41, 0x42, 0x43})};
    valtype pubkey{provider.ConsumeBytes<unsigned char>(wayscript::KeyDataSize(key_type))};
    pubkey.resize(wayscript::KeyDataSize(key_type));
    pubkey.insert(pubkey.begin(), key_type);
    valtype msg{provider.ConsumeBytes<unsigned char>(uint256::size())};
    msg.resize(uint256::size());
    const valtype sig{provider.ConsumeRemainingBytes<unsigned char>()};
    const bool valid{wayscript::VerifySignature(sig, pubkey, uint256{msg})};
    if (valid) {
        assert(wayscript::IsValidSignatureSize(key_type, sig));
        assert(sig.size() < wayscript::MAX_SIGNATURE_SIZE);
    }
}

FUZZ_TARGET(wayscript_large_elements)
{
    // Large elements come only from the witness: no script ends with more bytes in them than it started with.
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    std::vector<valtype> stack(provider.ConsumeIntegralInRange<size_t>(0, 12));
    for (valtype& item : stack) {
        const size_t size{provider.PickValueInArray<size_t>({0, 1, 2, 33, 49, 67, MAX_SCRIPT_ELEMENT_SIZE, MAX_SCRIPT_ELEMENT_SIZE + 1, MAX_WAYSCRIPT_ELEMENT_SIZE})};
        item.assign(size, provider.ConsumeIntegral<uint8_t>());
        if (!item.empty()) item[0] = provider.ConsumeIntegral<uint8_t>();
    }
    const valtype script_bytes{provider.ConsumeRemainingBytes<unsigned char>()};
    const CScript script{script_bytes.begin(), script_bytes.end()};
    const auto large_bytes{[](const std::vector<valtype>& items) {
        size_t total{0};
        for (const valtype& item : items) total += item.size() > MAX_SCRIPT_ELEMENT_SIZE ? item.size() : 0;
        return total;
    }};
    const size_t before{large_bytes(stack)};
    ScriptExecutionData execdata;
    execdata.m_validation_weight_left = 10'000;
    execdata.m_validation_weight_left_init = true;
    ScriptError err;
    (void)EvalScript(stack, script, SCRIPT_VERIFY_NONE, OddSignatureChecker(), SigVersion::WAYSCRIPT, execdata, &err);
    assert(large_bytes(stack) <= before);
}
