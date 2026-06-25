/**
 * \file stm32f429_dtls_config.h
 *
 * \brief DTLS configuration for STM32F429 - acts as client or server
 *        based on macro definitions.
 *
 * Usage:
 *   Define DTLS_ROLE_SERVER to build as DTLS server.
 *   Define DTLS_ROLE_CLIENT to build as DTLS client.
 *   If neither is defined, defaults to DTLS_ROLE_CLIENT.
 *
 *   Define DTLS_USE_PSK for pre-shared key mode (no certificates).
 *   Define DTLS_USE_CERTIFICATES for certificate-based authentication.
 *   If neither is defined, defaults to DTLS_USE_PSK.
 */

#ifndef STM32F429_DTLS_CONFIG_H
#define STM32F429_DTLS_CONFIG_H

/*
 * ============================================================
 *  Role selection: DTLS_ROLE_SERVER or DTLS_ROLE_CLIENT
 * ============================================================
 */
#if !defined(DTLS_ROLE_SERVER) && !defined(DTLS_ROLE_CLIENT)
#define DTLS_ROLE_CLIENT
#endif

#if defined(DTLS_ROLE_SERVER) && defined(DTLS_ROLE_CLIENT)
#error "Define only one of DTLS_ROLE_SERVER or DTLS_ROLE_CLIENT"
#endif

/*
 * ============================================================
 *  Authentication mode: DTLS_USE_PSK or DTLS_USE_CERTIFICATES
 * ============================================================
 */
#if !defined(DTLS_USE_PSK) && !defined(DTLS_USE_CERTIFICATES)
#define DTLS_USE_PSK
#endif

#if defined(DTLS_USE_PSK) && defined(DTLS_USE_CERTIFICATES)
#error "Define only one of DTLS_USE_PSK or DTLS_USE_CERTIFICATES"
#endif

/*
 * ============================================================
 *  Network configuration
 * ============================================================
 */
#if !defined(DTLS_SERVER_IP)
#define DTLS_SERVER_IP          "192.168.1.100"
#endif

#if !defined(DTLS_SERVER_PORT)
#define DTLS_SERVER_PORT        "4433"
#endif

#if !defined(DTLS_BIND_IP)
#define DTLS_BIND_IP            "0.0.0.0"
#endif

/*
 * ============================================================
 *  PSK configuration (when DTLS_USE_PSK is defined)
 * ============================================================
 */
#if defined(DTLS_USE_PSK)
#if !defined(DTLS_PSK_IDENTITY)
#define DTLS_PSK_IDENTITY       "Client_identity"
#endif

#if !defined(DTLS_PSK_KEY_HEX)
#define DTLS_PSK_KEY_HEX        "000102030405060708090a0b0c0d0e0f"
#endif
#endif /* DTLS_USE_PSK */

/*
 * ============================================================
 *  Timing and retry configuration
 * ============================================================
 */
#if !defined(DTLS_READ_TIMEOUT_MS)
#define DTLS_READ_TIMEOUT_MS    10000
#endif

#if !defined(DTLS_MAX_RETRY)
#define DTLS_MAX_RETRY          5
#endif

/*
 * ============================================================
 *  Buffer sizes (optimized for STM32F429 constrained memory)
 * ============================================================
 */
#if !defined(DTLS_IO_BUF_LEN)
#define DTLS_IO_BUF_LEN        1024
#endif

/*
 * ============================================================
 *  Debug level (0 = off, 1-4 = increasing verbosity)
 * ============================================================
 */
#if !defined(DTLS_DEBUG_LEVEL)
#define DTLS_DEBUG_LEVEL        0
#endif

/*
 * ============================================================
 *  MbedTLS feature configuration for STM32F429
 * ============================================================
 *
 *  The following macros must be defined in mbedtls_config.h or
 *  passed via compiler flags. This section documents what is
 *  required for each mode.
 *
 *  Common requirements:
 *    MBEDTLS_SSL_TLS_C
 *    MBEDTLS_SSL_PROTO_DTLS
 *    MBEDTLS_SSL_PROTO_TLS1_2
 *    MBEDTLS_TIMING_C  (or provide custom timer callbacks)
 *    MBEDTLS_NET_C     (or provide custom BIO callbacks)
 *
 *  Server-only:
 *    MBEDTLS_SSL_SRV_C
 *    MBEDTLS_SSL_COOKIE_C
 *    MBEDTLS_SSL_DTLS_HELLO_VERIFY
 *
 *  Client-only:
 *    MBEDTLS_SSL_CLI_C
 *
 *  PSK mode:
 *    MBEDTLS_KEY_EXCHANGE_PSK_ENABLED
 *
 *  Certificate mode:
 *    MBEDTLS_X509_CRT_PARSE_C
 *    MBEDTLS_PEM_PARSE_C
 *    MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED (or RSA variant)
 */

#endif /* STM32F429_DTLS_CONFIG_H */
