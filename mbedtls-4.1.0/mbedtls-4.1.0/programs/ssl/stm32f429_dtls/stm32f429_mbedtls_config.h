/**
 * \file stm32f429_mbedtls_config.h
 *
 * \brief Minimal MbedTLS configuration for DTLS on STM32F429.
 *
 * This config is optimized for STM32F429's constrained resources
 * while supporting both client and server roles with PSK or
 * certificate-based authentication.
 *
 * Usage: Set MBEDTLS_CONFIG_FILE to point to this file, or
 *        copy to your project's include path as mbedtls_config.h.
 *
 * To select PSK-only mode (smaller footprint):
 *   Build with -DSTM32_DTLS_PSK_ONLY
 *
 * To enable certificate support (larger footprint):
 *   Build without -DSTM32_DTLS_PSK_ONLY (default includes both)
 */

#ifndef STM32F429_MBEDTLS_CONFIG_H
#define STM32F429_MBEDTLS_CONFIG_H

/* ================================================================
 *  Core TLS/DTLS modules
 * ================================================================ */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_SRV_C
#define MBEDTLS_SSL_COOKIE_C

/* ================================================================
 *  Protocol support
 * ================================================================ */
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_PROTO_DTLS
#define MBEDTLS_SSL_DTLS_ANTI_REPLAY
#define MBEDTLS_SSL_DTLS_HELLO_VERIFY

/* ================================================================
 *  Key exchange
 * ================================================================ */
#define MBEDTLS_KEY_EXCHANGE_PSK_ENABLED

#if !defined(STM32_DTLS_PSK_ONLY)
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
#endif

/* ================================================================
 *  Certificate/X.509 support (when not PSK-only)
 * ================================================================ */
#if !defined(STM32_DTLS_PSK_ONLY)
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_PEM_PARSE_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#endif

/* ================================================================
 *  Platform and utility modules
 * ================================================================ */
#define MBEDTLS_NET_C
#define MBEDTLS_TIMING_C
#define MBEDTLS_ERROR_C
#define MBEDTLS_VERSION_C

/* Session cache for server mode */
#define MBEDTLS_SSL_CACHE_C

/* Maximum fragment length extension (saves RAM) */
#define MBEDTLS_SSL_MAX_FRAGMENT_LENGTH

/* ================================================================
 *  Buffer sizes (tuned for STM32F429 with ~256KB SRAM)
 * ================================================================
 *
 * Reduce these if memory is very tight. Minimum is ~256 bytes
 * but that limits the certificate/key sizes that can be handled.
 */
#define MBEDTLS_SSL_IN_CONTENT_LEN      4096
#define MBEDTLS_SSL_OUT_CONTENT_LEN     4096

/* For PSK-only mode, much smaller buffers suffice */
#if defined(STM32_DTLS_PSK_ONLY)
#undef MBEDTLS_SSL_IN_CONTENT_LEN
#undef MBEDTLS_SSL_OUT_CONTENT_LEN
#define MBEDTLS_SSL_IN_CONTENT_LEN      1024
#define MBEDTLS_SSL_OUT_CONTENT_LEN     1024
#endif

/* PSK length limit */
#define MBEDTLS_PSK_MAX_LEN     32  /* 256-bit keys */

/* ================================================================
 *  Debug support (optional, enable for development)
 * ================================================================ */
/* #define MBEDTLS_DEBUG_C */

/* ================================================================
 *  Ciphersuite selection
 * ================================================================
 *
 * Uncomment to restrict to specific ciphersuites for smaller code.
 * When commented out, all available suites are included.
 */
/*
#define MBEDTLS_SSL_CIPHERSUITES                         \
    MBEDTLS_TLS_PSK_WITH_AES_128_CCM_8,                 \
    MBEDTLS_TLS_PSK_WITH_AES_256_CCM_8,                 \
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
*/

/* ================================================================
 *  Hardware entropy source
 * ================================================================
 *
 * STM32F429 has a hardware RNG. Uncomment and implement the
 * entropy source for production use. For testing, the default
 * platform entropy source is used.
 */
/* #define MBEDTLS_ENTROPY_HARDWARE_ALT */

/* ================================================================
 *  Connection ID support for DTLS (optional, RFC 9146)
 * ================================================================ */
/* #define MBEDTLS_SSL_DTLS_CONNECTION_ID */

#endif /* STM32F429_MBEDTLS_CONFIG_H */
