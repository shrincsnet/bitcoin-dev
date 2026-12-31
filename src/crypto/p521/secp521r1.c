/* Copyright (c) 2026 The Bitcoin Core developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* The secp521r1 library (P-521) from the src/secp521r1 subtree. */
#include "../../secp521r1/p521/src/secp521r1.c"

#include "schnorr_equation.h"

/* The challenge and the encodings of BIP-Schnorr-secp521r1 differ from those of the
 * library's Schnorr module, which this shares only the verification equation with. */
int bitcoin_p521_schnorr_equation(const unsigned char *r66, const unsigned char *pubkey66, const unsigned char *e66, const unsigned char *s66)
{
    p521_ge r, p;
    p521_scalar e, s;
    int e_overflow = 0, s_overflow = 0;

    if (!p521_eckey_pubkey_parse_packed(&r, r66) || !p521_eckey_pubkey_parse_packed(&p, pubkey66)) return 0;
    p521_scalar_set_b66(&e, e66, &e_overflow);
    p521_scalar_set_b66(&s, s66, &s_overflow);
    if (e_overflow || s_overflow) return 0;
    return p521_schnorr_verify_equation(&r, &p, &e, &s);
}
