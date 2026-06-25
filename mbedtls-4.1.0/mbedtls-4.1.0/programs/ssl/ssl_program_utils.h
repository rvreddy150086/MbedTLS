/*
 *  Shared utility functions for SSL/TLS example programs.
 *
 *  These utilities consolidate common patterns that were previously
 *  duplicated across multiple SSL demo programs (ssl_client1, ssl_server,
 *  dtls_client, dtls_server, ssl_fork_server, ssl_mail_client, cert_app).
 *
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef MBEDTLS_PROGRAMS_SSL_PROGRAM_UTILS_H
#define MBEDTLS_PROGRAMS_SSL_PROGRAM_UTILS_H

#include "mbedtls/build_info.h"
#include "mbedtls/platform.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "mbedtls/error.h"
#include "psa/crypto.h"

#include <stdio.h>

/**
 * Standard debug callback for SSL programs.
 *
 * Prints debug messages in the format "file:line: message".
 * Suitable for use with mbedtls_ssl_conf_dbg().
 *
 * \param ctx   FILE pointer to write debug output to (typically stdout/stderr)
 * \param level Debug level (unused, kept for callback signature compatibility)
 * \param file  Source file name from the debug message
 * \param line  Source line number from the debug message
 * \param str   Debug message string
 */
void ssl_program_debug(void *ctx, int level,
                       const char *file, int line,
                       const char *str);

/**
 * Initialize PSA Crypto subsystem with standard error reporting.
 *
 * Calls psa_crypto_init() and prints an error message to stderr on failure.
 *
 * \return  0 on success, -1 on failure.
 */
int ssl_program_psa_crypto_init(void);

/**
 * Print the last error code with a human-readable description.
 *
 * Does nothing if MBEDTLS_ERROR_C is not defined or ret == 0.
 *
 * \param ret  The error code to display.
 */
void ssl_program_print_last_error(int ret);

/**
 * Print the result of peer certificate verification.
 *
 * Retrieves the verification result from the SSL context and prints
 * either "ok" or the verification failure details.
 *
 * \param ssl  Pointer to the SSL context after a completed handshake.
 */
void ssl_program_print_verify_result(const mbedtls_ssl_context *ssl);

/**
 * Load test CA root certificate(s) into an x509_crt structure.
 *
 * Uses the embedded test CA certificates (mbedtls_test_cas_pem).
 *
 * \param cacert  Pointer to an already-initialized x509_crt structure.
 *
 * \return        0 on success, or a negative error code on failure.
 *                A positive return value indicates some certificates were
 *                skipped (not a hard error).
 */
int ssl_program_load_test_ca_cert(mbedtls_x509_crt *cacert);

/**
 * Load test server certificate chain and private key.
 *
 * Parses the embedded test server certificate, appends the CA chain,
 * and parses the test server private key.
 *
 * \param srvcert  Pointer to an already-initialized x509_crt structure.
 * \param pkey     Pointer to an already-initialized pk_context structure.
 *
 * \return         0 on success, or a negative error code on failure.
 */
int ssl_program_load_test_srv_creds(mbedtls_x509_crt *srvcert,
                                    mbedtls_pk_context *pkey);

/**
 * Perform SSL/TLS handshake with retry on WANT_READ/WANT_WRITE.
 *
 * Loops calling mbedtls_ssl_handshake() until it succeeds or returns
 * an error other than WANT_READ/WANT_WRITE.
 *
 * \param ssl  Pointer to the SSL context.
 *
 * \return     0 on success, or a negative error code on failure.
 */
int ssl_program_do_handshake(mbedtls_ssl_context *ssl);

#endif /* MBEDTLS_PROGRAMS_SSL_PROGRAM_UTILS_H */
