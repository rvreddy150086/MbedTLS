/*
 *  Shared utility functions for SSL/TLS example programs.
 *
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "ssl_program_utils.h"
#include "test/certs.h"

#include <string.h>

void ssl_program_debug(void *ctx, int level,
                       const char *file, int line,
                       const char *str)
{
    ((void) level);

    mbedtls_fprintf((FILE *) ctx, "%s:%04d: %s", file, line, str);
    fflush((FILE *) ctx);
}

int ssl_program_psa_crypto_init(void)
{
    psa_status_t status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        mbedtls_fprintf(stderr,
                        "Failed to initialize PSA Crypto implementation: %d\n",
                        (int) status);
        return -1;
    }
    return 0;
}

void ssl_program_print_last_error(int ret)
{
#ifdef MBEDTLS_ERROR_C
    if (ret != 0) {
        char error_buf[100];
        mbedtls_strerror(ret, error_buf, sizeof(error_buf));
        mbedtls_printf("Last error was: %d - %s\n\n", ret, error_buf);
    }
#else
    ((void) ret);
#endif
}

void ssl_program_print_verify_result(const mbedtls_ssl_context *ssl)
{
    uint32_t flags;

    mbedtls_printf("  . Verifying peer X.509 certificate...");

    if ((flags = mbedtls_ssl_get_verify_result(ssl)) != 0) {
#if !defined(MBEDTLS_X509_REMOVE_INFO)
        char vrfy_buf[512];
#endif

        mbedtls_printf(" failed\n");

#if !defined(MBEDTLS_X509_REMOVE_INFO)
        mbedtls_x509_crt_verify_info(vrfy_buf, sizeof(vrfy_buf),
                                     "  ! ", flags);
        mbedtls_printf("%s\n", vrfy_buf);
#endif
    } else {
        mbedtls_printf(" ok\n");
    }
}

int ssl_program_load_test_ca_cert(mbedtls_x509_crt *cacert)
{
    int ret;

    mbedtls_printf("  . Loading the CA root certificate ...");
    fflush(stdout);

    ret = mbedtls_x509_crt_parse(cacert,
                                 (const unsigned char *) mbedtls_test_cas_pem,
                                 mbedtls_test_cas_pem_len);
    if (ret < 0) {
        mbedtls_printf(" failed\n  !  mbedtls_x509_crt_parse returned -0x%x\n\n",
                       (unsigned int) -ret);
        return ret;
    }

    mbedtls_printf(" ok (%d skipped)\n", ret);
    return ret;
}

int ssl_program_load_test_srv_creds(mbedtls_x509_crt *srvcert,
                                    mbedtls_pk_context *pkey)
{
    int ret;

    mbedtls_printf("\n  . Loading the server cert. and key...");
    fflush(stdout);

    ret = mbedtls_x509_crt_parse(srvcert,
                                 (const unsigned char *) mbedtls_test_srv_crt,
                                 mbedtls_test_srv_crt_len);
    if (ret != 0) {
        mbedtls_printf(" failed\n  !  mbedtls_x509_crt_parse returned %d\n\n",
                       ret);
        return ret;
    }

    ret = mbedtls_x509_crt_parse(srvcert,
                                 (const unsigned char *) mbedtls_test_cas_pem,
                                 mbedtls_test_cas_pem_len);
    if (ret != 0) {
        mbedtls_printf(" failed\n  !  mbedtls_x509_crt_parse returned %d\n\n",
                       ret);
        return ret;
    }

    ret = mbedtls_pk_parse_key(pkey,
                               (const unsigned char *) mbedtls_test_srv_key,
                               mbedtls_test_srv_key_len,
                               NULL, 0);
    if (ret != 0) {
        mbedtls_printf(" failed\n  !  mbedtls_pk_parse_key returned %d\n\n",
                       ret);
        return ret;
    }

    mbedtls_printf(" ok\n");
    return 0;
}

int ssl_program_do_handshake(mbedtls_ssl_context *ssl)
{
    int ret;

    while ((ret = mbedtls_ssl_handshake(ssl)) != 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
            ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            return ret;
        }
    }
    return 0;
}
