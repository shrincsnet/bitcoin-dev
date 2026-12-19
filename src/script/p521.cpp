// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/p521.h>

#include <script/script.h>

#include <secp521r1.h>
#include <secp521r1_schnorrsig.h>

#include <mutex>

bool P521Verify(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, std::span<const unsigned char> msg)
{
    // Run the library self-test once before using its static context.
    static std::once_flag once;
    std::call_once(once, secp521r1_selftest);
    // Only the 66-byte packed66 encoding: the parser also takes 67-byte
    // compressed and 133-byte uncompressed and hybrid keys, which are not
    // P-521 tapscript keys.
    if (pubkey.size() != P521_TAPSCRIPT_PUBKEY_SIZE || sig.size() != P521_TAPSCRIPT_SIGNATURE_SIZE) return false;
    secp521r1_pubkey pk;
    return secp521r1_ec_pubkey_parse(secp521r1_context_static, &pk, pubkey.data(), P521_TAPSCRIPT_PUBKEY_SIZE) &&
           secp521r1_schnorrsig_verify(secp521r1_context_static, sig.data(), msg.data(), msg.size(), &pk);
}
