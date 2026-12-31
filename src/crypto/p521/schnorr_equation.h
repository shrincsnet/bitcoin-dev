/* Copyright (c) 2026-present The Bitcoin Core developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef BITCOIN_CRYPTO_P521_SCHNORR_EQUATION_H
#define BITCOIN_CRYPTO_P521_SCHNORR_EQUATION_H

#ifdef __cplusplus
extern "C" {
#endif

/** Whether s*G == R + e*P on secp521r1, in variable time.
 *
 * r66 and pubkey66 are points in the library's packed encoding: X as 66 bytes, big endian, with the
 * parity of Y in the highest bit. e66 and s66 are 66-byte big endian integers. Returns 0 if a point
 * is not on the curve or not canonical, or if a scalar is not below the curve order. */
int bitcoin_p521_schnorr_equation(const unsigned char *r66, const unsigned char *pubkey66, const unsigned char *e66, const unsigned char *s66);

#ifdef __cplusplus
}
#endif

#endif /* BITCOIN_CRYPTO_P521_SCHNORR_EQUATION_H */
