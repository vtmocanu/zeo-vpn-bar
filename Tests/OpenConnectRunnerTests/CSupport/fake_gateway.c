#include "fake_gateway.h"
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

struct fake_gateway {
    int listener, client;
    uint16_t port;
    char host[INET_ADDRSTRLEN], pin[56];
    gnutls_x509_privkey_t key;
    gnutls_x509_crt_t cert;
    gnutls_certificate_credentials_t credentials;
    gnutls_session_t session;
    char request[32769];
    size_t request_length;
};

static void close_client(fake_gateway *g)
{
    if (g->session) {
        gnutls_deinit(g->session);
        g->session = NULL;
    }
    if (g->client >= 0) close(g->client);
    g->client = -1;
    memset_s(g->request, sizeof(g->request), 0, sizeof(g->request));
    g->request_length = 0;
}

void fake_gateway_free(fake_gateway *g)
{
    if (!g) return;
    close_client(g);
    if (g->listener >= 0) close(g->listener);
    if (g->credentials) gnutls_certificate_free_credentials(g->credentials);
    if (g->cert) gnutls_x509_crt_deinit(g->cert);
    if (g->key) gnutls_x509_privkey_deinit(g->key);
    free(g);
}

fake_gateway *fake_gateway_new(int *error)
{
    fake_gateway *g = calloc(1, sizeof(*g));
    if (!g) { *error = ENOMEM; return NULL; }
    g->listener = g->client = -1;
    int r;
    gnutls_pubkey_t public_key = NULL;
    gnutls_datum_t spki = {0}, encoded = {0};
    unsigned char serial[16], digest[32];
#define CHECK(call) do { r = (call); if (r < 0) goto failed; } while (0)
    CHECK(gnutls_x509_privkey_init(&g->key));
    CHECK(gnutls_x509_privkey_generate(g->key, GNUTLS_PK_RSA, 2048, 0));
    CHECK(gnutls_x509_crt_init(&g->cert));
    CHECK(gnutls_x509_crt_set_version(g->cert, 3));
    CHECK(gnutls_rnd(GNUTLS_RND_RANDOM, serial, sizeof(serial)));
    serial[0] &= 0x7f;
    CHECK(gnutls_x509_crt_set_serial(g->cert, serial, sizeof(serial)));
    CHECK(gnutls_x509_crt_set_dn(g->cert, "CN=vpn.example.com", NULL));
    CHECK(gnutls_x509_crt_set_key(g->cert, g->key));
    CHECK(gnutls_x509_crt_set_activation_time(g->cert, time(NULL) - 60));
    CHECK(gnutls_x509_crt_set_expiration_time(g->cert, time(NULL) + 3600));
    CHECK(gnutls_x509_crt_set_key_usage(g->cert, GNUTLS_KEY_DIGITAL_SIGNATURE | GNUTLS_KEY_KEY_ENCIPHERMENT));
    CHECK(gnutls_x509_crt_sign2(g->cert, g->cert, g->key, GNUTLS_DIG_SHA256, 0));
    CHECK(gnutls_pubkey_init(&public_key));
    CHECK(gnutls_pubkey_import_x509(public_key, g->cert, 0));
    CHECK(gnutls_pubkey_export2(public_key, GNUTLS_X509_FMT_DER, &spki));
    CHECK(gnutls_hash_fast(GNUTLS_DIG_SHA256, spki.data, spki.size, digest));
    gnutls_datum_t hash = {digest, sizeof(digest)};
    CHECK(gnutls_base64_encode2(&hash, &encoded));
    if (encoded.size != 44) { r = -EINVAL; goto failed; }
    snprintf(g->pin, sizeof(g->pin), "pin-sha256:%.*s", (int)encoded.size, encoded.data);
    CHECK(gnutls_certificate_allocate_credentials(&g->credentials));
    CHECK(gnutls_certificate_set_x509_key(g->credentials, &g->cert, 1, g->key));
    g->listener = socket(AF_INET, SOCK_STREAM, 0);
    if (g->listener < 0) { r = -errno; goto failed; }
    struct sockaddr_in address = { .sin_len = sizeof(address), .sin_family = AF_INET };
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (!inet_ntop(AF_INET, &address.sin_addr, g->host, sizeof(g->host))) { r = -errno; goto failed; }
    if (bind(g->listener, (void *)&address, sizeof(address)) || listen(g->listener, 4)) { r = -errno; goto failed; }
    socklen_t length = sizeof(address);
    if (getsockname(g->listener, (void *)&address, &length)) { r = -errno; goto failed; }
    g->port = ntohs(address.sin_port);
    gnutls_pubkey_deinit(public_key);
    gnutls_free(spki.data);
    gnutls_free(encoded.data);
    *error = 0;
    return g;
failed:
    if (public_key) gnutls_pubkey_deinit(public_key);
    gnutls_free(spki.data);
    gnutls_free(encoded.data);
    fake_gateway_free(g);
    *error = r;
    return NULL;
#undef CHECK
}

uint16_t fake_gateway_port(const fake_gateway *g) { return g->port; }
const char *fake_gateway_host(const fake_gateway *g) { return g->host; }
const char *fake_gateway_pin(const fake_gateway *g) { return g->pin; }

int fake_gateway_read_request(fake_gateway *g)
{
    close_client(g);
    struct pollfd ready = { .fd = g->listener, .events = POLLIN };
    int r = poll(&ready, 1, 10000);
    if (r <= 0) return r == 0 ? -ETIMEDOUT : -errno;
    g->client = accept(g->listener, NULL, NULL);
    if (g->client < 0) return -errno;
    struct timeval timeout = { .tv_sec = 10 };
    int on = 1;
    if (setsockopt(g->client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(g->client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(g->client, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on))) return -errno;
    if ((r = gnutls_init(&g->session, GNUTLS_SERVER)) < 0) return r;
    if ((r = gnutls_set_default_priority(g->session)) < 0) return r;
    if ((r = gnutls_credentials_set(g->session, GNUTLS_CRD_CERTIFICATE, g->credentials)) < 0) return r;
    gnutls_transport_set_int(g->session, g->client);
    gnutls_handshake_set_timeout(g->session, 10000);
    do { r = gnutls_handshake(g->session); } while (r == GNUTLS_E_INTERRUPTED);
    if (r < 0) return r;
    size_t wanted = 0;
    while (g->request_length < sizeof(g->request) - 1) {
        ssize_t n = gnutls_record_recv(g->session, g->request + g->request_length,
                                     sizeof(g->request) - 1 - g->request_length);
        if (n == GNUTLS_E_INTERRUPTED) continue;
        if (n <= 0) return n == 0 ? -ECONNRESET : (int)n;
        g->request_length += (size_t)n;
        g->request[g->request_length] = 0;
        char *end = strstr(g->request, "\r\n\r\n");
        if (!end) continue;
        if (!wanted) {
            size_t header = (size_t)(end + 4 - g->request);
            char *field = strcasestr(g->request, "\r\nContent-Length:");
            long body = field && field < end ? strtol(field + 17, NULL, 10) : 0;
            if (body < 0 || (size_t)body > sizeof(g->request) - 1 - header) return -EMSGSIZE;
            wanted = header + (size_t)body;
        }
        if (g->request_length >= wanted) return 0;
    }
    return -EMSGSIZE;
}

int fake_gateway_request_contains(const fake_gateway *g, const char *text)
{
    return strstr(g->request, text) != NULL;
}

unsigned int fake_gateway_request_bytes(const fake_gateway *g)
{
    return (unsigned int)g->request_length;
}

static int send_bytes(fake_gateway *g, const char *bytes, size_t count)
{
    while (count) {
        ssize_t n = gnutls_record_send(g->session, bytes, count);
        if (n == GNUTLS_E_INTERRUPTED) continue;
        if (n <= 0) return n == 0 ? -EIO : (int)n;
        bytes += n;
        count -= (size_t)n;
    }
    return 0;
}

int fake_gateway_respond(fake_gateway *g, const char *xml)
{
    char header[256];
    int length = snprintf(header, sizeof(header),
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", strlen(xml));
    if (length < 0 || (size_t)length >= sizeof(header)) return -EMSGSIZE;
    int r = send_bytes(g, header, (size_t)length);
    if (!r) r = send_bytes(g, xml, strlen(xml));
    close_client(g);
    return r;
}
