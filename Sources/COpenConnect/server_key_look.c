#include "server_key_look.h"
#include "copenconnect_shim.h"
#include <arpa/inet.h>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <string.h>

/* The settings OpenConnect 9.21 uses by default (gnutls.c,
 * openconnect_open_https). A server with more than one certificate chooses by
 * them, so the look and the later connection are shown the same one. */
static const char priorities[] = "NORMAL:-VERS-SSL3.0:+SHA256:%COMPAT:-3DES-CBC:-ARCFOUR-128";

struct look_context {
    struct server_key_look *look;
    int accept;
    int called;
    int usable;
};

static int copy_chain(struct server_key_look *look, const gnutls_datum_t *certificates, unsigned int count)
{
    if (!certificates || count == 0 || certificates[0].size == 0 ||
        certificates[0].size > SERVER_KEY_LOOK_CERTIFICATE_BYTES) return -1;
    size_t total = 0;
    int fits = count <= SERVER_KEY_LOOK_CERTIFICATES;
    for (unsigned int i = 0; fits && i < count; i++) {
        fits = certificates[i].size > 0 && certificates[i].size <= SERVER_KEY_LOOK_CERTIFICATE_BYTES &&
               certificates[i].size <= SERVER_KEY_LOOK_CHAIN_BYTES - total;
        if (fits) total += certificates[i].size;
    }
    look->chain_omitted = !fits;
    look->count = fits ? count : 1;
    size_t offset = 0;
    for (unsigned int i = 0; i < look->count; i++) {
        memcpy(look->chain + offset, certificates[i].data, certificates[i].size);
        look->lengths[i] = certificates[i].size;
        offset += certificates[i].size;
    }
    return 0;
}

static int hash_key(struct server_key_look *look, const gnutls_datum_t *certificate)
{
    gnutls_x509_crt_t parsed = NULL;
    gnutls_pubkey_t key = NULL;
    gnutls_datum_t encoded = {0};
    int result = gnutls_x509_crt_init(&parsed);
    if (result >= 0) result = gnutls_x509_crt_import(parsed, certificate, GNUTLS_X509_FMT_DER);
    if (result >= 0) result = gnutls_pubkey_init(&key);
    if (result >= 0) result = gnutls_pubkey_import_x509(key, parsed, 0);
    if (result >= 0) result = gnutls_pubkey_export2(key, GNUTLS_X509_FMT_DER, &encoded);
    if (result >= 0) result = gnutls_hash_fast(GNUTLS_DIG_SHA256, encoded.data, encoded.size, look->digest);
    gnutls_free(encoded.data);
    if (key) gnutls_pubkey_deinit(key);
    if (parsed) gnutls_x509_crt_deinit(parsed);
    return result;
}

/* Runs for every server certificate and refuses it, except in one test. */
static int refuse_certificate(gnutls_session_t session)
{
    struct look_context *context = gnutls_session_get_ptr(session);
    unsigned int count = 0;
    const gnutls_datum_t *certificates = gnutls_certificate_get_peers(session, &count);
    context->called = 1;
    context->usable = copy_chain(context->look, certificates, count) == 0 &&
                      hash_key(context->look, &certificates[0]) >= 0;
    return context->accept ? 0 : GNUTLS_E_CERTIFICATE_ERROR;
}

/* The same rule as OpenConnect's string_is_hostname (ssl.c): an address
 * literal is not sent as a server name. */
static int is_host_name(const char *host)
{
    struct in_addr address;
    return !inet_aton(host, &address) && !strchr(host, ':');
}

const unsigned char *server_key_look_chain(const struct server_key_look *look) { return look->chain; }

int server_key_look(int socket, const char *host, unsigned int timeout_ms,
                    int accept_certificate, struct server_key_look *look)
{
    memset(look, 0, sizeof(*look));
    if (copenconnect_initialize() != 0) return SERVER_KEY_LOOK_NO_TLS;
    struct look_context context = { .look = look, .accept = accept_certificate };
    gnutls_certificate_credentials_t credentials = NULL;
    gnutls_session_t session = NULL;
    int result = gnutls_certificate_allocate_credentials(&credentials);
    if (result >= 0) {
        gnutls_certificate_set_verify_function(credentials, refuse_certificate);
        result = gnutls_init(&session, GNUTLS_CLIENT | GNUTLS_FORCE_CLIENT_CERT);
    }
    if (result >= 0) {
        gnutls_session_set_ptr(session, &context);
        if (is_host_name(host)) result = gnutls_server_name_set(session, GNUTLS_NAME_DNS, host, strlen(host));
    }
    if (result >= 0) result = gnutls_priority_set_direct(session, priorities, NULL);
    if (result >= 0) result = gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, credentials);
    int completed = 0;
    if (result >= 0) {
        gnutls_record_disable_padding(session);
        gnutls_transport_set_int(session, socket);
        gnutls_handshake_set_timeout(session, timeout_ms);
        do { result = gnutls_handshake(session); } while (result < 0 && !gnutls_error_is_fatal(result));
        completed = result >= 0;
    }
    /* The session ends without a closing message, with the caller's socket. */
    if (session) gnutls_deinit(session);
    if (credentials) gnutls_certificate_free_credentials(credentials);
    if (completed) return SERVER_KEY_LOOK_ACCEPTED;
    if (!context.called) return SERVER_KEY_LOOK_NO_TLS;
    return context.usable ? SERVER_KEY_LOOK_SEEN : SERVER_KEY_LOOK_UNUSABLE;
}
