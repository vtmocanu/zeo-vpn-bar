#include "live_gateway.h"
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define LIVE_PIN_SIZE 56

struct live_gateway_tls {
    gnutls_x509_privkey_t key, ca_key;
    gnutls_x509_crt_t cert, ca;
    gnutls_certificate_credentials_t credentials;
    gnutls_datum_t client; /* the required client certificate's DER, or empty */
    char pin[LIVE_PIN_SIZE];
};

struct live_gateway_conn {
    int descriptor;
    int established;
    const live_gateway_tls *tls;
    gnutls_session_t session;
};

struct live_gateway_client {
    int descriptor;
    gnutls_session_t session;
    gnutls_certificate_credentials_t credentials;
    char pin[LIVE_PIN_SIZE];
};

static int64_t now_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int prepare_descriptor(int descriptor)
{
    int flags = fcntl(descriptor, F_GETFL);
    int on = 1;
    if (flags < 0 || fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl(descriptor, F_SETFD, FD_CLOEXEC) < 0 ||
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) < 0) return -errno;
    return 0;
}

/* Test seam: the next `count` refusal accepts on the listener bound to
 * `port` fail with `error` instead of calling accept. */
static pthread_mutex_t injected_lock = PTHREAD_MUTEX_INITIALIZER;
static uint16_t injected_port;
static int injected_error;
static unsigned int injected_count;

void live_gateway_test_inject_accept_errors(uint16_t port, int error, unsigned int count)
{
    pthread_mutex_lock(&injected_lock);
    injected_port = port;
    injected_error = error;
    injected_count = count;
    pthread_mutex_unlock(&injected_lock);
}

unsigned int live_gateway_test_injected_accept_errors_left(void)
{
    pthread_mutex_lock(&injected_lock);
    unsigned int left = injected_count;
    pthread_mutex_unlock(&injected_lock);
    return left;
}

static int refusal_accept(int listener)
{
    pthread_mutex_lock(&injected_lock);
    int error = 0;
    if (injected_count > 0) {
        struct sockaddr_in address;
        socklen_t length = sizeof(address);
        if (getsockname(listener, (struct sockaddr *)&address, &length) == 0 &&
            ntohs(address.sin_port) == injected_port) {
            injected_count--;
            error = injected_error;
        }
    }
    pthread_mutex_unlock(&injected_lock);
    if (error) {
        errno = error;
        return -1;
    }
    return accept(listener, NULL, NULL);
}

/* Accepts and closes pending connections until none is left, *refused
 * reaches limit, or accept fails. A retryable failure (EINTR, ECONNABORTED)
 * also returns, so the caller rechecks its deadline and stop signal before
 * the listener is tried again. Whatever is still pending stays queued. */
static void refuse_pending(int listener, unsigned int limit, unsigned int *refused)
{
    while (*refused < limit) {
        int client = refusal_accept(listener);
        if (client < 0) return;
        close(client);
        (*refused)++;
    }
}

/* Waits until descriptor is ready for events, the deadline passes, or stop_fd
 * is readable; meanwhile refuses pending connections on listener until
 * *refused reaches refuse_limit, and then stops watching the listener. */
static int wait_ready(int descriptor, short events, int64_t deadline, int listener, int stop_fd,
                      unsigned int refuse_limit, unsigned int *refused)
{
    for (;;) {
        int64_t left = deadline - now_ms();
        if (left <= 0) return -ETIMEDOUT;
        struct pollfd ready[3];
        nfds_t count = 0;
        ready[count++] = (struct pollfd){ .fd = descriptor, .events = events };
        nfds_t stop_index = count, listener_index = count;
        if (stop_fd >= 0) { stop_index = count; ready[count++] = (struct pollfd){ .fd = stop_fd, .events = POLLIN }; }
        int watch_listener = listener >= 0 && refused && *refused < refuse_limit;
        if (watch_listener) { listener_index = count; ready[count++] = (struct pollfd){ .fd = listener, .events = POLLIN }; }
        int result = poll(ready, count, left > INT_MAX ? INT_MAX : (int)left);
        if (result < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (result == 0) return -ETIMEDOUT;
        if (stop_fd >= 0 && ready[stop_index].revents) return -ECANCELED;
        if (watch_listener && (ready[listener_index].revents & POLLIN)) refuse_pending(listener, refuse_limit, refused);
        if (ready[0].revents & POLLNVAL) return -EBADF;
        if (ready[0].revents & (events | POLLHUP | POLLERR)) return 0;
    }
}

static int64_t deadline_after(int timeout_ms)
{
    return now_ms() + (timeout_ms > 0 ? timeout_ms : 0);
}

int live_gateway_key_generate(unsigned char **der, size_t *size)
{
    gnutls_x509_privkey_t key = NULL;
    gnutls_datum_t out = {0};
    int result = gnutls_x509_privkey_init(&key);
    if (result >= 0)
        result = gnutls_x509_privkey_generate(key, GNUTLS_PK_ECDSA,
                                              GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0);
    if (result >= 0)
        result = gnutls_x509_privkey_export2_pkcs8(key, GNUTLS_X509_FMT_DER, NULL, GNUTLS_PKCS_PLAIN, &out);
    if (key) gnutls_x509_privkey_deinit(key);
    if (result < 0) return -EPROTO;
    unsigned char *copy = malloc(out.size);
    if (!copy) {
        memset_s(out.data, out.size, 0, out.size);
        gnutls_free(out.data);
        return -ENOMEM;
    }
    memcpy(copy, out.data, out.size);
    memset_s(out.data, out.size, 0, out.size);
    gnutls_free(out.data);
    *der = copy;
    *size = out.size;
    return 0;
}

void live_gateway_bytes_free(unsigned char *bytes, size_t size)
{
    if (!bytes) return;
    memset_s(bytes, size, 0, size);
    free(bytes);
}

static int import_key(gnutls_x509_privkey_t *key, const unsigned char *der, size_t size)
{
    if (size == 0 || size > 16384) return GNUTLS_E_INVALID_REQUEST;
    gnutls_datum_t datum = { .data = (unsigned char *)der, .size = (unsigned int)size };
    int result = gnutls_x509_privkey_init(key);
    if (result < 0) return result;
    result = gnutls_x509_privkey_import_pkcs8(*key, &datum, GNUTLS_X509_FMT_DER, NULL, GNUTLS_PKCS_PLAIN);
    if (result < 0) return result;
    unsigned int bits = 0;
    if (gnutls_x509_privkey_get_pk_algorithm2(*key, &bits) != GNUTLS_PK_ECDSA) return GNUTLS_E_INVALID_REQUEST;
    return 0;
}

static int issue(gnutls_x509_crt_t *cert, gnutls_x509_privkey_t key, const char *dn,
                 gnutls_x509_crt_t issuer, gnutls_x509_privkey_t issuer_key, int is_ca,
                 unsigned int validity_seconds)
{
    unsigned char serial[16];
    int r;
#define ISSUE_CHECK(call) do { r = (call); if (r < 0) return r; } while (0)
    ISSUE_CHECK(gnutls_x509_crt_init(cert));
    ISSUE_CHECK(gnutls_x509_crt_set_version(*cert, 3));
    ISSUE_CHECK(gnutls_rnd(GNUTLS_RND_NONCE, serial, sizeof(serial)));
    serial[0] &= 0x7f;
    ISSUE_CHECK(gnutls_x509_crt_set_serial(*cert, serial, sizeof(serial)));
    ISSUE_CHECK(gnutls_x509_crt_set_dn(*cert, dn, NULL));
    ISSUE_CHECK(gnutls_x509_crt_set_key(*cert, key));
    time_t now = time(NULL);
    ISSUE_CHECK(gnutls_x509_crt_set_activation_time(*cert, now - 60));
    ISSUE_CHECK(gnutls_x509_crt_set_expiration_time(*cert, now + (time_t)validity_seconds));
    ISSUE_CHECK(gnutls_x509_crt_set_basic_constraints(*cert, is_ca, -1));
    ISSUE_CHECK(gnutls_x509_crt_set_key_usage(*cert, is_ca ? GNUTLS_KEY_KEY_CERT_SIGN | GNUTLS_KEY_CRL_SIGN
                                                           : GNUTLS_KEY_DIGITAL_SIGNATURE));
    if (!is_ca) {
        uint32_t loopback = htonl(INADDR_LOOPBACK);
        ISSUE_CHECK(gnutls_x509_crt_set_subject_alt_name(*cert, GNUTLS_SAN_DNSNAME, "localhost", 9, 0));
        ISSUE_CHECK(gnutls_x509_crt_set_subject_alt_name(*cert, GNUTLS_SAN_IPADDRESS, &loopback,
                                                         sizeof(loopback), GNUTLS_FSAN_APPEND));
        ISSUE_CHECK(gnutls_x509_crt_set_key_purpose_oid(*cert, GNUTLS_KP_TLS_WWW_SERVER, 0));
    }
    ISSUE_CHECK(gnutls_x509_crt_sign2(*cert, issuer ? issuer : *cert, issuer_key ? issuer_key : key,
                                      GNUTLS_DIG_SHA256, 0));
    return 0;
#undef ISSUE_CHECK
}

static int spki_pin(gnutls_pubkey_t key, char *pin)
{
    gnutls_datum_t spki = {0}, encoded = {0};
    unsigned char digest[32];
    int r = gnutls_pubkey_export2(key, GNUTLS_X509_FMT_DER, &spki);
    if (r >= 0) r = gnutls_hash_fast(GNUTLS_DIG_SHA256, spki.data, spki.size, digest);
    gnutls_datum_t hash = { digest, sizeof(digest) };
    if (r >= 0) r = gnutls_base64_encode2(&hash, &encoded);
    if (r >= 0 && encoded.size != 44) r = GNUTLS_E_INTERNAL_ERROR;
    if (r >= 0) snprintf(pin, LIVE_PIN_SIZE, "pin-sha256:%.*s", (int)encoded.size, encoded.data);
    gnutls_free(spki.data);
    gnutls_free(encoded.data);
    return r;
}

void live_gateway_tls_free(live_gateway_tls *tls)
{
    if (!tls) return;
    if (tls->credentials) gnutls_certificate_free_credentials(tls->credentials);
    if (tls->cert) gnutls_x509_crt_deinit(tls->cert);
    if (tls->ca) gnutls_x509_crt_deinit(tls->ca);
    if (tls->key) gnutls_x509_privkey_deinit(tls->key);
    if (tls->ca_key) gnutls_x509_privkey_deinit(tls->ca_key);
    gnutls_free(tls->client.data);
    free(tls);
}

live_gateway_tls *live_gateway_tls_new(const unsigned char *server_key, size_t server_size,
                                       const unsigned char *ca_key, size_t ca_size,
                                       unsigned int validity_seconds, int *error)
{
    live_gateway_tls *tls = calloc(1, sizeof(*tls));
    if (!tls) { *error = -ENOMEM; return NULL; }
    gnutls_pubkey_t public_key = NULL;
    int r;
#define TLS_CHECK(call) do { r = (call); if (r < 0) goto failed; } while (0)
    TLS_CHECK(import_key(&tls->key, server_key, server_size));
    TLS_CHECK(import_key(&tls->ca_key, ca_key, ca_size));
    TLS_CHECK(issue(&tls->ca, tls->ca_key, "CN=Fixture Live CA", NULL, NULL, 1, validity_seconds));
    TLS_CHECK(issue(&tls->cert, tls->key, "CN=localhost", tls->ca, tls->ca_key, 0, validity_seconds));
    TLS_CHECK(gnutls_pubkey_init(&public_key));
    TLS_CHECK(gnutls_pubkey_import_x509(public_key, tls->cert, 0));
    TLS_CHECK(spki_pin(public_key, tls->pin));
    TLS_CHECK(gnutls_certificate_allocate_credentials(&tls->credentials));
    gnutls_x509_crt_t chain[] = { tls->cert, tls->ca };
    TLS_CHECK(gnutls_certificate_set_x509_key(tls->credentials, chain, 2, tls->key));
    gnutls_pubkey_deinit(public_key);
    *error = 0;
    return tls;
failed:
    if (public_key) gnutls_pubkey_deinit(public_key);
    live_gateway_tls_free(tls);
    *error = -EPROTO;
    return NULL;
#undef TLS_CHECK
}

const char *live_gateway_tls_pin(const live_gateway_tls *tls) { return tls->pin; }

int live_gateway_tls_require_client(live_gateway_tls *tls, const unsigned char *pem, size_t size)
{
    if (size == 0 || size > 16384 || tls->client.data) return -EINVAL;
    gnutls_datum_t datum = { .data = (unsigned char *)pem, .size = (unsigned int)size };
    gnutls_x509_crt_t cert = NULL;
    int result = gnutls_x509_crt_init(&cert);
    if (result >= 0) result = gnutls_x509_crt_import(cert, &datum, GNUTLS_X509_FMT_PEM);
    if (result >= 0) result = gnutls_x509_crt_export2(cert, GNUTLS_X509_FMT_DER, &tls->client);
    if (cert) gnutls_x509_crt_deinit(cert);
    return result < 0 ? -EPROTO : 0;
}

int live_gateway_loopback_host(char *buffer, size_t size)
{
    struct in_addr address = { .s_addr = htonl(INADDR_LOOPBACK) };
    if (size < INET_ADDRSTRLEN || !inet_ntop(AF_INET, &address, buffer, (socklen_t)size)) return -EINVAL;
    return 0;
}

int live_gateway_listen(uint16_t port, uint16_t *bound)
{
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return -errno;
    int on = 1, result = 0;
    struct sockaddr_in address = { .sin_len = sizeof(address), .sin_family = AF_INET, .sin_port = htons(port) };
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    if (setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0 ||
        bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0 ||
        listen(listener, 8) < 0 ||
        getsockname(listener, (struct sockaddr *)&address, &length) < 0) result = -errno;
    if (!result) result = prepare_descriptor(listener);
    if (result) { close(listener); return result; }
    *bound = ntohs(address.sin_port);
    return listener;
}

int live_gateway_accept(int listener, int stop_fd, int timeout_ms)
{
    int64_t deadline = deadline_after(timeout_ms);
    for (;;) {
        int waited = wait_ready(listener, POLLIN, deadline, -1, stop_fd, 0, NULL);
        if (waited) return waited;
        int client = accept(listener, NULL, NULL);
        if (client < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED) continue;
            return -errno;
        }
        int prepared = prepare_descriptor(client);
        if (prepared) { close(client); return prepared; }
        return client;
    }
}

live_gateway_conn *live_gateway_conn_new(live_gateway_tls *tls, int descriptor, int *error)
{
    live_gateway_conn *conn = calloc(1, sizeof(*conn));
    if (!conn) { close(descriptor); *error = -ENOMEM; return NULL; }
    conn->descriptor = descriptor;
    conn->tls = tls;
    if (gnutls_init(&conn->session, GNUTLS_SERVER | GNUTLS_NONBLOCK) < 0 ||
        gnutls_set_default_priority(conn->session) < 0 ||
        gnutls_credentials_set(conn->session, GNUTLS_CRD_CERTIFICATE, tls->credentials) < 0) {
        live_gateway_conn_free(conn);
        *error = -EPROTO;
        return NULL;
    }
    /* No issuer is named, so the client sends the one certificate it has. */
    if (tls->client.data) gnutls_certificate_server_set_request(conn->session, GNUTLS_CERT_REQUIRE);
    gnutls_transport_set_int(conn->session, descriptor);
    *error = 0;
    return conn;
}

static int tls_handshake(gnutls_session_t session, int descriptor, int timeout_ms, int listener, int stop_fd,
                         unsigned int refuse_limit, unsigned int *refused)
{
    int64_t deadline = deadline_after(timeout_ms);
    for (;;) {
        int result = gnutls_handshake(session);
        if (result == 0) return 0;
        /* TLS 1.3 and TLS 1.2 name a missing client certificate differently. */
        if (result == GNUTLS_E_CERTIFICATE_REQUIRED || result == GNUTLS_E_NO_CERTIFICATE_FOUND) return -EACCES;
        if (result != GNUTLS_E_AGAIN && result != GNUTLS_E_INTERRUPTED) return -EPROTO;
        short events = gnutls_record_get_direction(session) ? POLLOUT : POLLIN;
        int waited = wait_ready(descriptor, events, deadline, listener, stop_fd, refuse_limit, refused);
        if (waited) return waited;
    }
}

static ssize_t tls_recv(gnutls_session_t session, int descriptor, void *buffer, size_t size, int timeout_ms,
                        int listener, int stop_fd, unsigned int refuse_limit, unsigned int *refused)
{
    int64_t deadline = deadline_after(timeout_ms);
    for (;;) {
        if (gnutls_record_check_pending(session) == 0) {
            int waited = wait_ready(descriptor, POLLIN, deadline, listener, stop_fd, refuse_limit, refused);
            if (waited) return waited;
        }
        ssize_t received = gnutls_record_recv(session, buffer, size);
        if (received >= 0) return received;
        if (received == GNUTLS_E_AGAIN || received == GNUTLS_E_INTERRUPTED) continue;
        if (received == GNUTLS_E_PREMATURE_TERMINATION) return 0;
        return -EPROTO;
    }
}

static int tls_send(gnutls_session_t session, int descriptor, const void *buffer, size_t size, int timeout_ms,
                    int stop_fd)
{
    int64_t deadline = deadline_after(timeout_ms);
    const unsigned char *bytes = buffer;
    while (size) {
        ssize_t sent = gnutls_record_send(session, bytes, size);
        if (sent == GNUTLS_E_AGAIN || sent == GNUTLS_E_INTERRUPTED) {
            int waited = wait_ready(descriptor, POLLOUT, deadline, -1, stop_fd, 0, NULL);
            if (waited) return waited;
            continue;
        }
        if (sent <= 0) return -EPROTO;
        bytes += sent;
        size -= (size_t)sent;
    }
    return 0;
}

int live_gateway_conn_handshake(live_gateway_conn *conn, int timeout_ms, int listener, int stop_fd,
                                unsigned int refuse_limit, unsigned int *refused)
{
    int result = tls_handshake(conn->session, conn->descriptor, timeout_ms, listener, stop_fd, refuse_limit, refused);
    if (result == 0) conn->established = 1;
    return result;
}

int live_gateway_conn_client_certificate(const live_gateway_conn *conn, unsigned char sha256[32])
{
    const gnutls_datum_t *required = &conn->tls->client;
    unsigned int count = 0;
    if (!conn->established || !required->data) return -EACCES;
    /* The handshake proved that the client has this certificate's key. */
    const gnutls_datum_t *sent = gnutls_certificate_get_peers(conn->session, &count);
    if (!sent || count == 0 || sent[0].size != required->size ||
        memcmp(sent[0].data, required->data, required->size) != 0) return -EACCES;
    return gnutls_hash_fast(GNUTLS_DIG_SHA256, sent[0].data, sent[0].size, sha256) < 0 ? -EPROTO : 0;
}

ssize_t live_gateway_conn_recv(live_gateway_conn *conn, void *buffer, size_t size, int timeout_ms,
                               int listener, int stop_fd, unsigned int refuse_limit, unsigned int *refused)
{
    return tls_recv(conn->session, conn->descriptor, buffer, size, timeout_ms, listener, stop_fd, refuse_limit, refused);
}

int live_gateway_conn_send(live_gateway_conn *conn, const void *buffer, size_t size, int timeout_ms, int stop_fd)
{
    return tls_send(conn->session, conn->descriptor, buffer, size, timeout_ms, stop_fd);
}

void live_gateway_conn_free(live_gateway_conn *conn)
{
    if (!conn) return;
    if (conn->session) {
        /* close_notify only on an established session; never block on it. */
        if (conn->established) (void)gnutls_bye(conn->session, GNUTLS_SHUT_WR);
        gnutls_deinit(conn->session);
    }
    if (conn->descriptor >= 0) close(conn->descriptor);
    free(conn);
}

int live_gateway_tcp_connect(uint16_t port, int timeout_ms)
{
    int descriptor = socket(AF_INET, SOCK_STREAM, 0);
    if (descriptor < 0) return -errno;
    int result = prepare_descriptor(descriptor);
    struct sockaddr_in address = { .sin_len = sizeof(address), .sin_family = AF_INET, .sin_port = htons(port) };
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (!result && connect(descriptor, (struct sockaddr *)&address, sizeof(address)) < 0) {
        if (errno != EINPROGRESS) result = -errno;
        else {
            result = wait_ready(descriptor, POLLOUT, deadline_after(timeout_ms), -1, -1, 0, NULL);
            int failure = 0;
            socklen_t length = sizeof(failure);
            if (!result && getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &failure, &length) < 0) result = -errno;
            if (!result && failure) result = -failure;
        }
    }
    if (result) { close(descriptor); return result; }
    return descriptor;
}

void live_gateway_client_free(live_gateway_client *client)
{
    if (!client) return;
    if (client->session) gnutls_deinit(client->session);
    if (client->credentials) gnutls_certificate_free_credentials(client->credentials);
    if (client->descriptor >= 0) close(client->descriptor);
    free(client);
}

static live_gateway_client *client_connect(uint16_t port, const char *priorities, int timeout_ms, int *error)
{
    live_gateway_client *client = calloc(1, sizeof(*client));
    if (!client) { *error = -ENOMEM; return NULL; }
    client->descriptor = live_gateway_tcp_connect(port, timeout_ms);
    if (client->descriptor < 0) { *error = client->descriptor; client->descriptor = -1; goto failed; }
    gnutls_x509_crt_t peer = NULL;
    gnutls_pubkey_t key = NULL;
    *error = -EPROTO;
    if (gnutls_certificate_allocate_credentials(&client->credentials) < 0 ||
        gnutls_init(&client->session, GNUTLS_CLIENT | GNUTLS_NONBLOCK) < 0 ||
        (priorities ? gnutls_priority_set_direct(client->session, priorities, NULL)
                    : gnutls_set_default_priority(client->session)) < 0 ||
        gnutls_credentials_set(client->session, GNUTLS_CRD_CERTIFICATE, client->credentials) < 0) goto failed;
    gnutls_transport_set_int(client->session, client->descriptor);
    int result = tls_handshake(client->session, client->descriptor, timeout_ms, -1, -1, 0, NULL);
    if (result) { *error = result; goto failed; }
    unsigned int count = 0;
    const gnutls_datum_t *certificates = gnutls_certificate_get_peers(client->session, &count);
    if (!certificates || count == 0 || gnutls_x509_crt_init(&peer) < 0) goto failed;
    if (gnutls_x509_crt_import(peer, &certificates[0], GNUTLS_X509_FMT_DER) < 0 || gnutls_pubkey_init(&key) < 0 ||
        gnutls_pubkey_import_x509(key, peer, 0) < 0 || spki_pin(key, client->pin) < 0) {
        if (key) gnutls_pubkey_deinit(key);
        gnutls_x509_crt_deinit(peer);
        goto failed;
    }
    gnutls_pubkey_deinit(key);
    gnutls_x509_crt_deinit(peer);
    *error = 0;
    return client;
failed:
    live_gateway_client_free(client);
    return NULL;
}

live_gateway_client *live_gateway_client_connect(uint16_t port, int timeout_ms, int *error)
{
    return client_connect(port, NULL, timeout_ms, error);
}

live_gateway_client *live_gateway_client_connect_tls(uint16_t port, int minor, int timeout_ms, int *error)
{
    if (minor != 2 && minor != 3) { *error = -EINVAL; return NULL; }
    return client_connect(port, minor == 2 ? "NORMAL:-VERS-ALL:+VERS-TLS1.2" : "NORMAL:-VERS-ALL:+VERS-TLS1.3",
                          timeout_ms, error);
}

const char *live_gateway_client_peer_pin(const live_gateway_client *client) { return client->pin; }

int live_gateway_client_send(live_gateway_client *client, const void *buffer, size_t size, int timeout_ms)
{
    return tls_send(client->session, client->descriptor, buffer, size, timeout_ms, -1);
}

ssize_t live_gateway_client_recv(live_gateway_client *client, void *buffer, size_t size, int timeout_ms)
{
    return tls_recv(client->session, client->descriptor, buffer, size, timeout_ms, -1, -1, 0, NULL);
}
