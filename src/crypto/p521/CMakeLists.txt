# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# P-521 Schnorr verification (bip-p521-tapscript) from the src/secp521r1
# subtree (rbitcoin-org/libsecp521r1), portable C.
add_library(bitcoin_p521 OBJECT EXCLUDE_FROM_ALL
  ../../secp521r1/p521/src/secp521r1.c
  ../../secp521r1/p521/src/precomputed_ecmult.c
  ../../secp521r1/p521/src/precomputed_ecmult_gen.c
)
target_include_directories(bitcoin_p521
  PRIVATE
    ${PROJECT_SOURCE_DIR}/src/secp521r1/p521/src
    ${PROJECT_SOURCE_DIR}/src/secp521r1/src
  PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src/secp521r1/p521/include>
)
# Verification needs the schnorrsig module, which requires extrakeys.
# The tables are generated for a window of 13. SECP521R1_STATIC: callers
# link the objects, not a DLL.
target_compile_definitions(bitcoin_p521
  PRIVATE
    ECMULT_WINDOW_SIZE=13
    ENABLE_MODULE_EXTRAKEYS
    ENABLE_MODULE_SCHNORRSIG
    SECP521R1_NO_API_VISIBILITY_ATTRIBUTES
  PUBLIC
    SECP521R1_STATIC
)
target_link_libraries(bitcoin_p521 PRIVATE sanitize_interface)
# Keep the subtree symbols hidden and exclude vendored C from tidy and iwyu.
set_target_properties(bitcoin_p521 PROPERTIES
  C_STANDARD 90
  C_EXTENSIONS ON
  C_VISIBILITY_PRESET hidden
  POSITION_INDEPENDENT_CODE ON
  EXPORT_COMPILE_COMMANDS OFF
  COMPILE_WARNING_AS_ERROR OFF
)
