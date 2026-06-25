/**
 * \file stm32f429_dtls.c
 *
 * \brief Unified DTLS client/server for STM32F429.
 *
 * Builds as either a DTLS client or DTLS server based on macros:
 *   - DTLS_ROLE_CLIENT (default) / DTLS_ROLE_SERVER
 *   - DTLS_USE_PSK (default) / DTLS_USE_CERTIFICATES
 *
 * See stm32f429_dtls_config.h for all configurable macros.
 */

#include "mbedtls/build_info.h"
#include "mbedtls/platform.h"
#include "stm32f429_dtls_config.h"

/*
 * ================================================================
 *  Compile-time prerequisite checks
 * ================================================================
 */

/* Common requirements */
#if !defined(MBEDTLS_SSL_TLS_C) || !defined(MBEDTLS_SSL_PROTO_DTLS)
#error "MBEDTLS_SSL_TLS_C and MBEDTLS_SSL_PROTO_DTLS are required"
#endif

#if !defined(MBEDTLS_NET_C)
#error "MBEDTLS_NET_C is required (or replace with custom BIO callbacks)"
#endif

#if !defined(MBEDTLS_TIMING_C)
#error "MBEDTLS_TIMING_C is required (or replace with custom timer callbacks)"
#endif

/* Role-specific requirements */
#if defined(DTLS_ROLE_SERVER)
  #if !defined(MBEDTLS_SSL_SRV_C)
  #error "MBEDTLS_SSL_SRV_C is required for server mode"
  #endif
  #if !defined(MBEDTLS_SSL_COOKIE_C)
  #error "MBEDTLS_SSL_COOKIE_C is required for DTLS server"
  #endif
#else /* DTLS_ROLE_CLIENT */
  #if !defined(MBEDTLS_SSL_CLI_C)
  #error "MBEDTLS_SSL_CLI_C is required for client mode"
  #endif
#endif

/* Auth mode requirements */
#if defined(DTLS_USE_CERTIFICATES)
  #if !defined(MBEDTLS_X509_CRT_PARSE_C) || !defined(MBEDTLS_PEM_PARSE_C)
  #error "MBEDTLS_X509_CRT_PARSE_C and MBEDTLS_PEM_PARSE_C are required for certificate mode"
  #endif
#elif defined(DTLS_USE_PSK)
  #if !defined(MBEDTLS_KEY_EXCHANGE_PSK_ENABLED)
  #error "MBEDTLS_KEY_EXCHANGE_PSK_ENABLED is required for PSK mode"
  #endif
#endif

/*
 * ================================================================
 *  Includes
 * ================================================================
 */
#include <string.h>
#include <stdio.h>

#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/error.h"
#include "mbedtls/timing.h"

#if defined(MBEDTLS_DEBUG_C)
#include "mbedtls/debug.h"
#endif

#if defined(DTLS_ROLE_SERVER)
#include "mbedtls/ssl_cookie.h"
  #if defined(MBEDTLS_SSL_CACHE_C)
  #include "mbedtls/ssl_cache.h"
  #endif
#endif

#if defined(DTLS_USE_CERTIFICATES)
#include "mbedtls/x509.h"
#include "test/certs.h"
#endif

/*
 * ================================================================
 *  PSK helper: parse hex string to binary
 * ================================================================
 */
#if defined(DTLS_USE_PSK)
static int hex_char_to_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int parse_hex_string(const char *hex, unsigned char *out, size_t max_len,
                            size_t *out_len)
{
    size_t hex_len = strlen(hex);
    size_t i;

    if (hex_len % 2 != 0 || hex_len / 2 > max_len) {
        return -1;
    }

    *out_len = hex_len / 2;

    for (i = 0; i < *out_len; i++) {
        int hi = hex_char_to_nibble(hex[2 * i]);
        int lo = hex_char_to_nibble(hex[2 * i + 1]);

        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (unsigned char) ((hi << 4) | lo);
    }

    return 0;
}
#endif /* DTLS_USE_PSK */

/*
 * ================================================================
 *  Debug callback
 * ================================================================
 */
#if defined(MBEDTLS_DEBUG_C)
static void dtls_debug_callback(void *ctx, int level,
                                const char *file, int line,
                                const char *str)
{
    ((void) level);
    mbedtls_fprintf((FILE *) ctx, "%s:%04d: %s", file, line, str);
    fflush((FILE *) ctx);
}
#endif

/*
 * ================================================================
 *  Error reporting helper
 * ================================================================
 */
static void print_error(const char *context, int ret)
{
#if defined(MBEDTLS_ERROR_C)
    char error_buf[128];
    mbedtls_strerror(ret, error_buf, sizeof(error_buf));
    mbedtls_printf("  ! %s returned -0x%04x: %s\n",
                   context, (unsigned int) -ret, error_buf);
#else
    mbedtls_printf("  ! %s returned -0x%04x\n",
                   context, (unsigned int) -ret);
#endif
}

/*
 * ================================================================
 *  Main application
 * ================================================================
 */
int main(int argc, char *argv[])
{
    int ret = 0;
    int len;
    unsigned char buf[DTLS_IO_BUF_LEN];

    /* SSL structures */
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_timing_delay_context timer;

    /* Network */
#if defined(DTLS_ROLE_SERVER)
    mbedtls_net_context listen_fd;
    mbedtls_net_context client_fd;
    unsigned char client_ip[16] = { 0 };
    size_t cliip_len;
    mbedtls_ssl_cookie_ctx cookie_ctx;
  #if defined(MBEDTLS_SSL_CACHE_C)
    mbedtls_ssl_cache_context cache;
  #endif
#else /* DTLS_ROLE_CLIENT */
    mbedtls_net_context server_fd;
    int retry_left = DTLS_MAX_RETRY;
#endif

    /* Certificate mode structures */
#if defined(DTLS_USE_CERTIFICATES)
  #if defined(DTLS_ROLE_SERVER)
    mbedtls_x509_crt srvcert;
    mbedtls_pk_context pkey;
  #else
    mbedtls_x509_crt cacert;
  #endif
#endif

    /* PSK mode data */
#if defined(DTLS_USE_PSK)
    unsigned char psk[32];
    size_t psk_len = 0;
#endif

    ((void) argc);
    ((void) argv);

    /*
     * 0. Initialize all structures
     */
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);

#if defined(DTLS_ROLE_SERVER)
    mbedtls_net_init(&listen_fd);
    mbedtls_net_init(&client_fd);
    mbedtls_ssl_cookie_init(&cookie_ctx);
  #if defined(MBEDTLS_SSL_CACHE_C)
    mbedtls_ssl_cache_init(&cache);
  #endif
#else
    mbedtls_net_init(&server_fd);
#endif

#if defined(DTLS_USE_CERTIFICATES)
  #if defined(DTLS_ROLE_SERVER)
    mbedtls_x509_crt_init(&srvcert);
    mbedtls_pk_init(&pkey);
  #else
    mbedtls_x509_crt_init(&cacert);
  #endif
#endif

    /*
     * 0a. Initialize PSA Crypto
     */
    {
        psa_status_t status = psa_crypto_init();
        if (status != PSA_SUCCESS) {
            mbedtls_printf("Failed to initialize PSA Crypto: %d\n",
                           (int) status);
            ret = MBEDTLS_ERR_SSL_HW_ACCEL_FAILED;
            goto exit;
        }
    }

#if defined(MBEDTLS_DEBUG_C)
    mbedtls_debug_set_threshold(DTLS_DEBUG_LEVEL);
#endif

#if defined(DTLS_ROLE_SERVER)
    mbedtls_printf("\n  STM32F429 DTLS Server\n");
#else
    mbedtls_printf("\n  STM32F429 DTLS Client\n");
#endif

#if defined(DTLS_USE_PSK)
    mbedtls_printf("  Auth mode: PSK\n");
#else
    mbedtls_printf("  Auth mode: Certificates\n");
#endif

    /*
     * 1. Parse PSK or load certificates
     */
#if defined(DTLS_USE_PSK)
    mbedtls_printf("  . Parsing PSK...");
    fflush(stdout);

    if (parse_hex_string(DTLS_PSK_KEY_HEX, psk, sizeof(psk), &psk_len) != 0) {
        mbedtls_printf(" failed\n  ! Invalid PSK hex string\n");
        ret = -1;
        goto exit;
    }
    mbedtls_printf(" ok (PSK length: %u bytes)\n", (unsigned) psk_len);
#endif /* DTLS_USE_PSK */

#if defined(DTLS_USE_CERTIFICATES)
    mbedtls_printf("  . Loading certificates...");
    fflush(stdout);

  #if defined(DTLS_ROLE_SERVER)
    ret = mbedtls_x509_crt_parse(&srvcert,
                                 (const unsigned char *) mbedtls_test_srv_crt,
                                 mbedtls_test_srv_crt_len);
    if (ret != 0) {
        print_error("mbedtls_x509_crt_parse (srv)", ret);
        goto exit;
    }

    ret = mbedtls_x509_crt_parse(&srvcert,
                                 (const unsigned char *) mbedtls_test_cas_pem,
                                 mbedtls_test_cas_pem_len);
    if (ret != 0) {
        print_error("mbedtls_x509_crt_parse (ca)", ret);
        goto exit;
    }

    ret = mbedtls_pk_parse_key(&pkey,
                               (const unsigned char *) mbedtls_test_srv_key,
                               mbedtls_test_srv_key_len, NULL, 0);
    if (ret != 0) {
        print_error("mbedtls_pk_parse_key", ret);
        goto exit;
    }
  #else /* DTLS_ROLE_CLIENT */
    ret = mbedtls_x509_crt_parse(&cacert,
                                 (const unsigned char *) mbedtls_test_cas_pem,
                                 mbedtls_test_cas_pem_len);
    if (ret < 0) {
        print_error("mbedtls_x509_crt_parse", ret);
        goto exit;
    }
  #endif
    mbedtls_printf(" ok\n");
#endif /* DTLS_USE_CERTIFICATES */

    /*
     * 2. Network setup
     */
#if defined(DTLS_ROLE_SERVER)
    mbedtls_printf("  . Binding to udp/%s/%s...",
                   DTLS_BIND_IP, DTLS_SERVER_PORT);
    fflush(stdout);

    ret = mbedtls_net_bind(&listen_fd, DTLS_BIND_IP,
                           DTLS_SERVER_PORT, MBEDTLS_NET_PROTO_UDP);
    if (ret != 0) {
        print_error("mbedtls_net_bind", ret);
        goto exit;
    }
    mbedtls_printf(" ok\n");
#else /* DTLS_ROLE_CLIENT */
    mbedtls_printf("  . Connecting to udp/%s/%s...",
                   DTLS_SERVER_IP, DTLS_SERVER_PORT);
    fflush(stdout);

    ret = mbedtls_net_connect(&server_fd, DTLS_SERVER_IP,
                              DTLS_SERVER_PORT, MBEDTLS_NET_PROTO_UDP);
    if (ret != 0) {
        print_error("mbedtls_net_connect", ret);
        goto exit;
    }
    mbedtls_printf(" ok\n");
#endif

    /*
     * 3. Configure SSL/DTLS
     */
    mbedtls_printf("  . Setting up the DTLS structure...");
    fflush(stdout);

    ret = mbedtls_ssl_config_defaults(&conf,
#if defined(DTLS_ROLE_SERVER)
                                      MBEDTLS_SSL_IS_SERVER,
#else
                                      MBEDTLS_SSL_IS_CLIENT,
#endif
                                      MBEDTLS_SSL_TRANSPORT_DATAGRAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        print_error("mbedtls_ssl_config_defaults", ret);
        goto exit;
    }

    mbedtls_ssl_conf_read_timeout(&conf, DTLS_READ_TIMEOUT_MS);

#if defined(MBEDTLS_DEBUG_C)
    mbedtls_ssl_conf_dbg(&conf, dtls_debug_callback, stdout);
#endif

    /* DTLS anti-replay protection */
#if defined(MBEDTLS_SSL_DTLS_ANTI_REPLAY)
    mbedtls_ssl_conf_dtls_anti_replay(&conf, MBEDTLS_SSL_ANTI_REPLAY_ENABLED);
#endif

    /*
     * 3a. Configure authentication
     */
#if defined(DTLS_USE_PSK)
  #if defined(DTLS_ROLE_SERVER)
    ret = mbedtls_ssl_conf_psk(&conf, psk, psk_len,
                               (const unsigned char *) DTLS_PSK_IDENTITY,
                               strlen(DTLS_PSK_IDENTITY));
    if (ret != 0) {
        print_error("mbedtls_ssl_conf_psk", ret);
        goto exit;
    }
  #else
    ret = mbedtls_ssl_conf_psk(&conf, psk, psk_len,
                               (const unsigned char *) DTLS_PSK_IDENTITY,
                               strlen(DTLS_PSK_IDENTITY));
    if (ret != 0) {
        print_error("mbedtls_ssl_conf_psk", ret);
        goto exit;
    }
  #endif
#endif /* DTLS_USE_PSK */

#if defined(DTLS_USE_CERTIFICATES)
  #if defined(DTLS_ROLE_SERVER)
    mbedtls_ssl_conf_ca_chain(&conf, srvcert.next, NULL);
    ret = mbedtls_ssl_conf_own_cert(&conf, &srvcert, &pkey);
    if (ret != 0) {
        print_error("mbedtls_ssl_conf_own_cert", ret);
        goto exit;
    }
  #else /* DTLS_ROLE_CLIENT */
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &cacert, NULL);
  #endif
#endif /* DTLS_USE_CERTIFICATES */

    /*
     * 3b. Server-specific: session cache and cookies
     */
#if defined(DTLS_ROLE_SERVER)
  #if defined(MBEDTLS_SSL_CACHE_C)
    mbedtls_ssl_conf_session_cache(&conf, &cache,
                                   mbedtls_ssl_cache_get,
                                   mbedtls_ssl_cache_set);
  #endif

    ret = mbedtls_ssl_cookie_setup(&cookie_ctx);
    if (ret != 0) {
        print_error("mbedtls_ssl_cookie_setup", ret);
        goto exit;
    }

    mbedtls_ssl_conf_dtls_cookies(&conf,
                                  mbedtls_ssl_cookie_write,
                                  mbedtls_ssl_cookie_check,
                                  &cookie_ctx);
#endif /* DTLS_ROLE_SERVER */

    /*
     * 4. Set up SSL context
     */
    ret = mbedtls_ssl_setup(&ssl, &conf);
    if (ret != 0) {
        print_error("mbedtls_ssl_setup", ret);
        goto exit;
    }

#if defined(DTLS_ROLE_CLIENT) && defined(DTLS_USE_CERTIFICATES)
    ret = mbedtls_ssl_set_hostname(&ssl, DTLS_SERVER_IP);
    if (ret != 0) {
        print_error("mbedtls_ssl_set_hostname", ret);
        goto exit;
    }
#endif

    mbedtls_ssl_set_timer_cb(&ssl, &timer,
                             mbedtls_timing_set_delay,
                             mbedtls_timing_get_delay);

    mbedtls_printf(" ok\n");

    /*
     * ============================================================
     *  SERVER main loop
     * ============================================================
     */
#if defined(DTLS_ROLE_SERVER)

reset:
#if defined(MBEDTLS_ERROR_C)
    if (ret != 0) {
        char error_buf[128];
        mbedtls_strerror(ret, error_buf, sizeof(error_buf));
        mbedtls_printf("Last error was: %d - %s\n\n", ret, error_buf);
    }
#endif

    mbedtls_net_free(&client_fd);
    mbedtls_ssl_session_reset(&ssl);

    /*
     * 5. Wait for a client connection
     */
    mbedtls_printf("  . Waiting for a remote connection...");
    fflush(stdout);

    ret = mbedtls_net_accept(&listen_fd, &client_fd,
                             client_ip, sizeof(client_ip), &cliip_len);
    if (ret != 0) {
        print_error("mbedtls_net_accept", ret);
        goto exit;
    }

    ret = mbedtls_ssl_set_client_transport_id(&ssl,
                                              client_ip, cliip_len);
    if (ret != 0) {
        print_error("mbedtls_ssl_set_client_transport_id", ret);
        goto exit;
    }

    mbedtls_ssl_set_bio(&ssl, &client_fd,
                        mbedtls_net_send,
                        mbedtls_net_recv,
                        mbedtls_net_recv_timeout);

    mbedtls_printf(" ok\n");

    /*
     * 6. Handshake
     */
    mbedtls_printf("  . Performing the DTLS handshake...");
    fflush(stdout);

    do {
        ret = mbedtls_ssl_handshake(&ssl);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ ||
             ret == MBEDTLS_ERR_SSL_WANT_WRITE);

    if (ret == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED) {
        mbedtls_printf(" hello verification requested\n");
        ret = 0;
        goto reset;
    } else if (ret != 0) {
        print_error("mbedtls_ssl_handshake", ret);
        goto reset;
    }

    mbedtls_printf(" ok\n");

    /*
     * 7. Read request
     */
    mbedtls_printf("  < Read from client:");
    fflush(stdout);

    len = sizeof(buf) - 1;
    memset(buf, 0, sizeof(buf));

    do {
        ret = mbedtls_ssl_read(&ssl, buf, (size_t) len);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ ||
             ret == MBEDTLS_ERR_SSL_WANT_WRITE);

    if (ret <= 0) {
        switch (ret) {
            case MBEDTLS_ERR_SSL_TIMEOUT:
                mbedtls_printf(" timeout\n\n");
                goto reset;

            case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
                mbedtls_printf(" connection was closed gracefully\n");
                goto close_notify;

            default:
                print_error("mbedtls_ssl_read", ret);
                goto reset;
        }
    }

    len = ret;
    mbedtls_printf(" %d bytes read\n\n%s\n\n", len, buf);

    /*
     * 8. Echo response
     */
    mbedtls_printf("  > Write to client:");
    fflush(stdout);

    do {
        ret = mbedtls_ssl_write(&ssl, buf, (size_t) len);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ ||
             ret == MBEDTLS_ERR_SSL_WANT_WRITE);

    if (ret < 0) {
        print_error("mbedtls_ssl_write", ret);
        goto exit;
    }

    len = ret;
    mbedtls_printf(" %d bytes written\n\n%s\n\n", len, buf);

    /*
     * 9. Close connection
     */
close_notify:
    mbedtls_printf("  . Closing the connection...");

    do {
        ret = mbedtls_ssl_close_notify(&ssl);
    } while (ret == MBEDTLS_ERR_SSL_WANT_WRITE);
    ret = 0;

    mbedtls_printf(" done\n");

    goto reset;

#else /* DTLS_ROLE_CLIENT */

    /*
     * ============================================================
     *  CLIENT flow
     * ============================================================
     */

    /*
     * 5. Set BIO
     */
    mbedtls_ssl_set_bio(&ssl, &server_fd,
                        mbedtls_net_send,
                        mbedtls_net_recv,
                        mbedtls_net_recv_timeout);

    /*
     * 6. Handshake
     */
    mbedtls_printf("  . Performing the DTLS handshake...");
    fflush(stdout);

    do {
        ret = mbedtls_ssl_handshake(&ssl);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ ||
             ret == MBEDTLS_ERR_SSL_WANT_WRITE);

    if (ret != 0) {
        print_error("mbedtls_ssl_handshake", ret);
        goto exit;
    }

    mbedtls_printf(" ok\n");

    /*
     * 7. Verify server certificate (certificate mode only)
     */
#if defined(DTLS_USE_CERTIFICATES)
    {
        uint32_t flags;
        mbedtls_printf("  . Verifying peer X.509 certificate...");

        flags = mbedtls_ssl_get_verify_result(&ssl);
        if (flags != 0) {
  #if !defined(MBEDTLS_X509_REMOVE_INFO)
            char vrfy_buf[512];
            mbedtls_x509_crt_verify_info(vrfy_buf, sizeof(vrfy_buf),
                                         "  ! ", flags);
            mbedtls_printf(" failed\n%s\n", vrfy_buf);
  #else
            mbedtls_printf(" failed (flags = 0x%08x)\n", (unsigned) flags);
  #endif
        } else {
            mbedtls_printf(" ok\n");
        }
    }
#endif /* DTLS_USE_CERTIFICATES */

    /*
     * 8. Write request
     */
send_request:
    mbedtls_printf("  > Write to server:");
    fflush(stdout);

    {
        const char *message = "Echo this";
        len = (int) strlen(message);

        do {
            ret = mbedtls_ssl_write(&ssl, (unsigned char *) message,
                                    (size_t) len);
        } while (ret == MBEDTLS_ERR_SSL_WANT_READ ||
                 ret == MBEDTLS_ERR_SSL_WANT_WRITE);

        if (ret < 0) {
            print_error("mbedtls_ssl_write", ret);
            goto exit;
        }

        len = ret;
        mbedtls_printf(" %d bytes written\n\n%s\n\n", len, message);
    }

    /*
     * 9. Read response
     */
    mbedtls_printf("  < Read from server:");
    fflush(stdout);

    len = sizeof(buf) - 1;
    memset(buf, 0, sizeof(buf));

    do {
        ret = mbedtls_ssl_read(&ssl, buf, (size_t) len);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ ||
             ret == MBEDTLS_ERR_SSL_WANT_WRITE);

    if (ret <= 0) {
        switch (ret) {
            case MBEDTLS_ERR_SSL_TIMEOUT:
                mbedtls_printf(" timeout\n\n");
                if (retry_left-- > 0) {
                    goto send_request;
                }
                goto exit;

            case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
                mbedtls_printf(" connection was closed gracefully\n");
                goto close_notify;

            default:
                print_error("mbedtls_ssl_read", ret);
                goto exit;
        }
    }

    len = ret;
    mbedtls_printf(" %d bytes read\n\n%s\n\n", len, buf);

    /*
     * 10. Close connection
     */
close_notify:
    mbedtls_printf("  . Closing the connection...");

    do {
        ret = mbedtls_ssl_close_notify(&ssl);
    } while (ret == MBEDTLS_ERR_SSL_WANT_WRITE);
    ret = 0;

    mbedtls_printf(" done\n");

#endif /* DTLS_ROLE_SERVER / DTLS_ROLE_CLIENT */

    /*
     * Final clean-ups
     */
exit:

#if defined(MBEDTLS_ERROR_C)
    if (ret != 0) {
        char error_buf[128];
        mbedtls_strerror(ret, error_buf, sizeof(error_buf));
        mbedtls_printf("Last error was: %d - %s\n\n", ret, error_buf);
    }
#endif

#if defined(DTLS_ROLE_SERVER)
    mbedtls_net_free(&client_fd);
    mbedtls_net_free(&listen_fd);
    mbedtls_ssl_cookie_free(&cookie_ctx);
  #if defined(MBEDTLS_SSL_CACHE_C)
    mbedtls_ssl_cache_free(&cache);
  #endif
#else
    mbedtls_net_free(&server_fd);
#endif

#if defined(DTLS_USE_CERTIFICATES)
  #if defined(DTLS_ROLE_SERVER)
    mbedtls_x509_crt_free(&srvcert);
    mbedtls_pk_free(&pkey);
  #else
    mbedtls_x509_crt_free(&cacert);
  #endif
#endif

    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_psa_crypto_free();

    if (ret < 0) {
        ret = 1;
    }

    mbedtls_exit(ret);
}
