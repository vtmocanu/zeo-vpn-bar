#include "fake_gateway.h"
#include "copenconnect_shim.h"
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>
#include <gnutls/pkcs12.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>

struct fake_gateway {
    int listener, client, refusal_lease;
    uint16_t port;
    char host[INET_ADDRSTRLEN], pin[56];
    gnutls_x509_privkey_t key;
    gnutls_x509_crt_t cert;
    gnutls_x509_privkey_t ca_key;
    gnutls_x509_crt_t ca;
    int require_client, client_authenticated, client_certificate_seen;
    int watch_unsent, closed_unsent; /* of the last read: its peer closed before a first byte */
    const char *priorities; /* NULL uses the library's default */
    gnutls_x509_privkey_t second_key;
    gnutls_x509_crt_t second_cert;
    gnutls_certificate_credentials_t credentials;
    gnutls_session_t session;
    char request[32769];
    size_t request_length;
    pthread_t monitor;
    int monitoring, monitor_pipe[2], monitor_result;
    atomic_uint connections;
    atomic_int stage;
    /* Test seams of the in-tunnel phase, for this gateway only. */
    _Atomic int64_t clock_offset;
    void (*_Atomic hook)(fake_gateway *g, int point);
    gnutls_pk_algorithm_t key_algorithm;
    unsigned int key_bits;
    uint64_t keygen_microseconds;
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
    if (g->monitoring) fake_gateway_monitor_stop(g);
    close_client(g);
    if (g->listener >= 0) close(g->listener);
    if (g->refusal_lease >= 0) close(g->refusal_lease);
    if (g->credentials) gnutls_certificate_free_credentials(g->credentials);
    if (g->cert) gnutls_x509_crt_deinit(g->cert);
    if (g->key) gnutls_x509_privkey_deinit(g->key);
    if (g->second_cert) gnutls_x509_crt_deinit(g->second_cert);
    if (g->second_key) gnutls_x509_privkey_deinit(g->second_key);
    if (g->ca) gnutls_x509_crt_deinit(g->ca);
    if (g->ca_key) gnutls_x509_privkey_deinit(g->ca_key);
    free(g);
}

static int make_certificate(gnutls_x509_crt_t *cert, gnutls_x509_privkey_t key,
                            const char *dn, gnutls_x509_crt_t issuer,
                            gnutls_x509_privkey_t issuer_key, int is_ca)
{
    int result;
    unsigned char serial[16];
#define CERT_CHECK(call) do { result = (call); if (result < 0) return result; } while (0)
    CERT_CHECK(gnutls_x509_crt_init(cert));
    CERT_CHECK(gnutls_x509_crt_set_version(*cert, 3));
    CERT_CHECK(gnutls_rnd(GNUTLS_RND_RANDOM, serial, sizeof(serial)));
    serial[0] &= 0x7f;
    CERT_CHECK(gnutls_x509_crt_set_serial(*cert, serial, sizeof(serial)));
    CERT_CHECK(gnutls_x509_crt_set_dn(*cert, dn, NULL));
    CERT_CHECK(gnutls_x509_crt_set_key(*cert, key));
    CERT_CHECK(gnutls_x509_crt_set_activation_time(*cert, time(NULL) - 60));
    CERT_CHECK(gnutls_x509_crt_set_expiration_time(*cert, time(NULL) + 3600));
    CERT_CHECK(gnutls_x509_crt_set_basic_constraints(*cert, is_ca, -1));
    unsigned usage = is_ca ? GNUTLS_KEY_KEY_CERT_SIGN | GNUTLS_KEY_CRL_SIGN :
                             GNUTLS_KEY_DIGITAL_SIGNATURE | GNUTLS_KEY_KEY_ENCIPHERMENT;
    CERT_CHECK(gnutls_x509_crt_set_key_usage(*cert, usage));
    CERT_CHECK(gnutls_x509_crt_sign2(*cert, issuer ? issuer : *cert,
                                  issuer_key ? issuer_key : key, GNUTLS_DIG_SHA256, 0));
    return 0;
#undef CERT_CHECK
}

/* The names and the purpose of a server certificate, signed again. */
static int finish_server_certificate(gnutls_x509_crt_t cert, gnutls_x509_crt_t issuer, gnutls_x509_privkey_t issuer_key)
{
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    int result = gnutls_x509_crt_set_subject_alt_name(cert, GNUTLS_SAN_DNSNAME, "localhost", 9, 0);
    if (result >= 0) result = gnutls_x509_crt_set_subject_alt_name(cert, GNUTLS_SAN_IPADDRESS, &loopback, sizeof(loopback), GNUTLS_FSAN_APPEND);
    if (result >= 0) result = gnutls_x509_crt_set_key_purpose_oid(cert, GNUTLS_KP_TLS_WWW_SERVER, 0);
    if (result >= 0) result = gnutls_x509_crt_sign2(cert, issuer, issuer_key, GNUTLS_DIG_SHA256, 0);
    return result;
}

static fake_gateway *create_gateway(int *error, int refusal_lease, int rsa)
{
    fake_gateway *g = calloc(1, sizeof(*g));
    if (!g) { *error = ENOMEM; return NULL; }
    g->listener = g->client = g->refusal_lease = -1;
    atomic_init(&g->connections, 0);
    atomic_init(&g->stage, 0);
    g->key_algorithm = rsa ? GNUTLS_PK_RSA : GNUTLS_PK_ECDSA;
    g->key_bits = rsa ? 2048 : GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1);
    int r;
    gnutls_pubkey_t public_key = NULL;
    gnutls_datum_t spki = {0}, encoded = {0};
    unsigned char digest[32];
#define CHECK(call) do { r = (call); if (r < 0) goto failed; } while (0)
    struct timespec keygen_start, keygen_end;
    clock_gettime(CLOCK_MONOTONIC, &keygen_start);
    CHECK(gnutls_x509_privkey_init(&g->key));
    CHECK(gnutls_x509_privkey_generate(g->key, g->key_algorithm, g->key_bits, 0));
    CHECK(gnutls_x509_privkey_init(&g->ca_key));
    CHECK(gnutls_x509_privkey_generate(g->ca_key, g->key_algorithm, g->key_bits, 0));
    clock_gettime(CLOCK_MONOTONIC, &keygen_end);
    int64_t keygen_ns = (int64_t)(keygen_end.tv_sec - keygen_start.tv_sec) * INT64_C(1000000000) + keygen_end.tv_nsec - keygen_start.tv_nsec;
    g->keygen_microseconds = (uint64_t)(keygen_ns / 1000);
    CHECK(make_certificate(&g->ca, g->ca_key, "CN=Fixture CA", NULL, NULL, 1));
    CHECK(make_certificate(&g->cert, g->key, "CN=localhost", g->ca, g->ca_key, 0));
    CHECK(finish_server_certificate(g->cert, g->ca, g->ca_key));
    CHECK(gnutls_pubkey_init(&public_key));
    CHECK(gnutls_pubkey_import_x509(public_key, g->cert, 0));
    CHECK(gnutls_pubkey_export2(public_key, GNUTLS_X509_FMT_DER, &spki));
    CHECK(gnutls_hash_fast(GNUTLS_DIG_SHA256, spki.data, spki.size, digest));
    gnutls_datum_t hash = {digest, sizeof(digest)};
    CHECK(gnutls_base64_encode2(&hash, &encoded));
    if (encoded.size != 44) { r = -EINVAL; goto failed; }
    snprintf(g->pin, sizeof(g->pin), "pin-sha256:%.*s", (int)encoded.size, encoded.data);
    CHECK(gnutls_certificate_allocate_credentials(&g->credentials));
    gnutls_x509_crt_t chain[] = {g->cert, g->ca};
    CHECK(gnutls_certificate_set_x509_key(g->credentials, chain, 2, g->key));
    CHECK(gnutls_certificate_set_x509_trust(g->credentials, &g->ca, 1));
    g->listener = socket(AF_INET, SOCK_STREAM, 0);
    if (g->listener < 0) { r = -errno; goto failed; }
    struct sockaddr_in address = { .sin_len = sizeof(address), .sin_family = AF_INET };
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (!inet_ntop(AF_INET, &address.sin_addr, g->host, sizeof(g->host))) { r = -errno; goto failed; }
    if (refusal_lease) {
        for (unsigned port = 16384; port < 32768; port++) {
            int udp = socket(AF_INET, SOCK_DGRAM, 0);
            if (udp < 0) { r = -errno; goto failed; }
            address.sin_port = htons((uint16_t)port);
            if (!bind(udp, (void *)&address, sizeof(address)) &&
                !bind(g->listener, (void *)&address, sizeof(address))) {
                g->refusal_lease = udp;
                break;
            }
            close(udp);
        }
        if (g->refusal_lease < 0) { r = -EADDRINUSE; goto failed; }
    } else if (bind(g->listener, (void *)&address, sizeof(address))) { r = -errno; goto failed; }
    if (listen(g->listener, 4)) { r = -errno; goto failed; }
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

fake_gateway *fake_gateway_new(int *error) { return create_gateway(error, 0, 0); }
fake_gateway *fake_gateway_new_rsa(int *error) { return create_gateway(error, 0, 1); }
fake_gateway *fake_gateway_new_with_refusal_lease(int *error) { return create_gateway(error, 1, 0); }
uint64_t fake_gateway_keygen_microseconds(const fake_gateway *g) { return g->keygen_microseconds; }

uint16_t fake_gateway_port(const fake_gateway *g) { return g->port; }
const char *fake_gateway_host(const fake_gateway *g) { return g->host; }
const char *fake_gateway_pin(const fake_gateway *g) { return g->pin; }

int fake_gateway_read_request(fake_gateway *g)
{
    close_client(g);
    g->closed_unsent = 0;
    atomic_store(&g->stage, 1); /* waiting for accept */
    struct pollfd ready = { .fd = g->listener, .events = POLLIN };
    int r = poll(&ready, 1, 10000);
    if (r <= 0) return r == 0 ? -ETIMEDOUT : -errno;
    g->client = accept(g->listener, NULL, NULL);
    if (g->client < 0) return -errno;
    atomic_store(&g->stage, 2); /* accepted */
    struct timeval timeout = { .tv_sec = 10 };
    int on = 1;
    if (setsockopt(g->client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(g->client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(g->client, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on))) return -errno;
    if (g->watch_unsent) {
        /* A look that takes nothing: did the peer leave without a single byte?
         * What comes next is the same either way. */
        char first;
        ssize_t seen;
        do { seen = recv(g->client, &first, 1, MSG_PEEK); } while (seen < 0 && errno == EINTR);
        g->closed_unsent = seen == 0 || (seen < 0 && errno == ECONNRESET);
    }
    if ((r = gnutls_init(&g->session, GNUTLS_SERVER)) < 0) return r;
    r = g->priorities ? gnutls_priority_set_direct(g->session, g->priorities, NULL) : gnutls_set_default_priority(g->session);
    if (r < 0) return r;
    if ((r = gnutls_credentials_set(g->session, GNUTLS_CRD_CERTIFICATE, g->credentials)) < 0) return r;
    if (g->require_client) gnutls_certificate_server_set_request(g->session, GNUTLS_CERT_REQUIRE);
    gnutls_transport_set_int(g->session, g->client);
    gnutls_handshake_set_timeout(g->session, 10000);
    atomic_store(&g->stage, 3); /* TLS handshake */
    do { r = gnutls_handshake(g->session); } while (r == GNUTLS_E_INTERRUPTED);
    unsigned sent = 0;
    if (gnutls_certificate_get_peers(g->session, &sent) && sent) g->client_certificate_seen = 1;
    if (r < 0) return r;
    if (g->require_client) {
        unsigned count = 0, status = 0;
        if (!gnutls_certificate_get_peers(g->session, &count) || count == 0) return -EACCES;
        r = gnutls_certificate_verify_peers2(g->session, &status);
        if (r < 0 || status != 0) return -EACCES;
        g->client_authenticated = 1;
    }
    size_t wanted = 0;
    atomic_store(&g->stage, 4); /* HTTP request */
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
        if (g->request_length >= wanted) { atomic_store(&g->stage, 5); return 0; }
    }
    return -EMSGSIZE;
}

void fake_gateway_watch_unsent(fake_gateway *g) { g->watch_unsent = 1; }
int fake_gateway_closed_without_a_byte(const fake_gateway *g) { return g->closed_unsent; }

int fake_gateway_wait_next_client(fake_gateway *g, int timeout_ms)
{
    struct pollfd ready = { .fd = g->listener, .events = POLLIN };
    int r;
    do { r = poll(&ready, 1, timeout_ms); } while (r < 0 && errno == EINTR);
    if (r <= 0) return r == 0 ? -ETIMEDOUT : -errno;
    return ready.revents & POLLIN ? 0 : -EIO;
}

int fake_gateway_request_contains(const fake_gateway *g, const char *text)
{
    return strstr(g->request, text) != NULL;
}

unsigned int fake_gateway_request_bytes(const fake_gateway *g)
{
    return (unsigned int)g->request_length;
}

int fake_gateway_saw_client_hello(const fake_gateway *g)
{
    return g->session && gnutls_handshake_get_last_in(g->session) != (gnutls_handshake_description_t)-1;
}

int fake_gateway_client_closing(const fake_gateway *g)
{
    struct pollfd client = { .fd = g->client, .events = POLLIN };
    int r;
    if (g->client < 0) return 1;
    do { r = poll(&client, 1, 0); } while (r < 0 && errno == EINTR);
    return r > 0 && (client.revents & (POLLHUP | POLLERR)) != 0;
}

int fake_gateway_client_left(const fake_gateway *g)
{
    char byte;
    ssize_t n;
    if (g->client < 0) return 0;
    do { n = recv(g->client, &byte, 1, MSG_PEEK | MSG_DONTWAIT); } while (n < 0 && errno == EINTR);
    return n == 0 || (n < 0 && (errno == ECONNRESET || errno == ENOTCONN || errno == EPIPE));
}

int fake_gateway_stage(const fake_gateway *g) { return atomic_load(&g->stage); }

void fake_gateway_close_connection(fake_gateway *g) { close_client(g); }

/* Keeps the connection open and says nothing until the client leaves it. */
int fake_gateway_wait_client_gone(fake_gateway *g)
{
    char byte;
    ssize_t n;
    do { n = gnutls_record_recv(g->session, &byte, 1); } while (n == GNUTLS_E_INTERRUPTED);
    if (n > 0) return -EINVAL;
    return n == GNUTLS_E_AGAIN ? -ETIMEDOUT : 0;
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
    return fake_gateway_respond_status(g, 200, xml);
}

int fake_gateway_respond_status(fake_gateway *g, int status, const char *xml)
{
    char header[256];
    int length = snprintf(header, sizeof(header),
        "HTTP/1.1 %d Fixture\r\nContent-Type: text/xml\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", status, strlen(xml));
    if (length < 0 || (size_t)length >= sizeof(header)) return -EMSGSIZE;
    int r = send_bytes(g, header, (size_t)length);
    if (!r) r = send_bytes(g, xml, strlen(xml));
    close_client(g);
    return r;
}

int fake_gateway_respond_until_close(fake_gateway *g, const char *body)
{
    static const char header[] = "HTTP/1.1 200 Fixture\r\nContent-Type: text/xml\r\nConnection: close\r\n\r\n";
    int r = send_bytes(g, header, sizeof(header) - 1);
    if (!r) r = send_bytes(g, body, strlen(body));
    close_client(g);
    return r;
}

int fake_gateway_ca_trusted(const fake_gateway *g)
{
    unsigned status = 0;
    int result = gnutls_x509_crt_verify(g->cert, &g->ca, 1, 0, &status);
    return result == 0 && status == 0;
}

int fake_gateway_client_authenticated(const fake_gateway *g) { return g->client_authenticated; }
int fake_gateway_client_certificate_seen(const fake_gateway *g) { return g->client_certificate_seen; }

static int require_identity(fake_gateway *g, const char *path, const char *passphrase, int legacy)
{
    int result = 0, descriptor = -1;
    gnutls_x509_privkey_t key = NULL;
    gnutls_x509_crt_t cert = NULL;
    gnutls_pkcs12_t identity = NULL;
    gnutls_pkcs12_bag_t keys = NULL, certificates = NULL;
    gnutls_datum_t der = {0};
    unsigned char key_id_data[32];
    size_t key_id_size = sizeof(key_id_data);
    gnutls_datum_t key_id = { .data = key_id_data, .size = 0 };
#define ID_CHECK(call) do { result = (call); if (result < 0) goto done; } while (0)
    ID_CHECK(gnutls_x509_privkey_init(&key));
    ID_CHECK(gnutls_x509_privkey_generate(key, g->key_algorithm, g->key_bits, 0));
    ID_CHECK(make_certificate(&cert, key, "CN=client.example.com", g->ca, g->ca_key, 0));
    ID_CHECK(gnutls_x509_crt_set_key_purpose_oid(cert, GNUTLS_KP_TLS_WWW_CLIENT, 0));
    ID_CHECK(gnutls_x509_crt_sign2(cert, g->ca, g->ca_key, GNUTLS_DIG_SHA256, 0));
    ID_CHECK(gnutls_pkcs12_init(&identity));
    ID_CHECK(gnutls_pkcs12_bag_init(&keys));
    ID_CHECK(gnutls_pkcs12_bag_set_privkey(keys, key, passphrase,
        legacy ? GNUTLS_PKCS_PKCS12_3DES : GNUTLS_PKCS_PBES2_AES_256));
    if (legacy) {
        ID_CHECK(gnutls_x509_crt_get_key_id(cert, 0, key_id_data, &key_id_size));
        key_id.size = (unsigned int)key_id_size;
        ID_CHECK(gnutls_pkcs12_bag_set_key_id(keys, 0, &key_id));
    }
    ID_CHECK(gnutls_pkcs12_set_bag(identity, keys));
    ID_CHECK(gnutls_pkcs12_bag_init(&certificates));
    ID_CHECK(gnutls_pkcs12_bag_set_crt(certificates, cert));
    ID_CHECK(gnutls_pkcs12_bag_set_crt(certificates, g->ca));
    if (legacy) ID_CHECK(gnutls_pkcs12_bag_set_key_id(certificates, 0, &key_id));
    ID_CHECK(gnutls_pkcs12_bag_encrypt(certificates, passphrase,
        legacy ? GNUTLS_PKCS_PKCS12_3DES : GNUTLS_PKCS_PBES2_AES_256));
    ID_CHECK(gnutls_pkcs12_set_bag(identity, certificates));
    if (legacy) {
        ID_CHECK(gnutls_pkcs12_generate_mac2(identity, GNUTLS_MAC_SHA1, passphrase));
    } else {
        ID_CHECK(gnutls_pkcs12_generate_mac(identity, passphrase));
    }
    ID_CHECK(gnutls_pkcs12_export2(identity, GNUTLS_X509_FMT_DER, &der));
    descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (descriptor < 0) { result = -errno; goto done; }
    size_t offset = 0;
    while (offset < der.size) {
        ssize_t written = write(descriptor, der.data + offset, der.size - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) { result = -EIO; goto done; }
        offset += (size_t)written;
    }
    g->require_client = 1;
    result = 0;
done:
    if (descriptor >= 0) close(descriptor);
    if (der.data) { memset_s(der.data, der.size, 0, der.size); gnutls_free(der.data); }
    if (certificates) gnutls_pkcs12_bag_deinit(certificates);
    if (keys) gnutls_pkcs12_bag_deinit(keys);
    if (identity) gnutls_pkcs12_deinit(identity);
    if (cert) gnutls_x509_crt_deinit(cert);
    if (key) gnutls_x509_privkey_deinit(key);
    return result;
#undef ID_CHECK
}

int fake_gateway_require_identity(fake_gateway *g, const char *path, const char *passphrase)
{
    return require_identity(g, path, passphrase, 0);
}

int fake_gateway_require_legacy_identity(fake_gateway *g, const char *path, const char *passphrase)
{
    return require_identity(g, path, passphrase, 1);
}

static void *monitor_connections(void *opaque)
{
    fake_gateway *g = opaque;
    struct pollfd ready[2] = {{ .fd = g->listener, .events = POLLIN },
                             { .fd = g->monitor_pipe[0], .events = POLLIN }};
    for (;;) {
        int result = poll(ready, 2, -1);
        if (result < 0 && errno == EINTR) continue;
        if (result < 0) { g->monitor_result = -errno; break; }
        if (ready[0].revents & POLLIN) {
            for (;;) {
                int client = accept(g->listener, NULL, NULL);
                if (client < 0 && errno == EINTR) continue;
                if (client < 0) break;
                atomic_fetch_add(&g->connections, 1);
                close(client);
            }
        }
        if (ready[1].revents & POLLIN) break;
    }
    return NULL;
}

int fake_gateway_monitor_start(fake_gateway *g)
{
    if (g->monitoring) return -EINVAL;
    if (fcntl(g->listener, F_SETFL, O_NONBLOCK) < 0 || pipe(g->monitor_pipe) < 0) return -errno;
    int result = pthread_create(&g->monitor, NULL, monitor_connections, g);
    if (result) { close(g->monitor_pipe[0]); close(g->monitor_pipe[1]); return -result; }
    g->monitoring = 1;
    return 0;
}

int fake_gateway_monitor_stop(fake_gateway *g)
{
    if (!g->monitoring) return 0;
    char byte = 1;
    ssize_t written;
    do { written = write(g->monitor_pipe[1], &byte, 1); } while (written < 0 && errno == EINTR);
    if (written != 1) return -EIO;
    int result = pthread_join(g->monitor, NULL);
    if (result) return -result;
    close(g->monitor_pipe[0]); close(g->monitor_pipe[1]);
    g->monitoring = 0;
    return g->monitor_result;
}

unsigned int fake_gateway_connections(const fake_gateway *g) { return atomic_load(&g->connections); }

int fake_gateway_accept_without_tls(fake_gateway *g)
{
    close_client(g);
    struct pollfd ready = { .fd = g->listener, .events = POLLIN };
    int result = poll(&ready, 1, 10000);
    if (result <= 0) return -ETIMEDOUT;
    g->client = accept(g->listener, NULL, NULL);
    return g->client < 0 ? -errno : 0;
}

static int send_cstp_response(fake_gateway *g, int status, const char *headers, const char *end)
{
    char first[128];
    int size = snprintf(first, sizeof(first), "HTTP/1.1 %d Fixture\r\n", status);
    if (size < 0 || (size_t)size >= sizeof(first)) return -EINVAL;
    size_t header_size = strlen(headers);
    size_t end_size = strlen(end);
    if (header_size > SIZE_MAX - (size_t)size - end_size) return -EMSGSIZE;
    size_t total = (size_t)size + header_size + end_size;
    /* OpenConnect 9.21 cstp.c:361-382 returns immediately on HTTP 401;
     * gnutls.c:2561 closes without close_notify. Keep the complete response
     * in one TLS record so there is no later send racing that valid close.
     * Source: https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz */
    if (total > gnutls_record_get_max_size(g->session)) return -EMSGSIZE;
    char *response = malloc(total);
    if (!response) return -ENOMEM;
    memcpy(response, first, (size_t)size);
    memcpy(response + size, headers, header_size);
    memcpy(response + size + header_size, end, end_size);
    int result = send_bytes(g, response, total);
    free(response);
    return result;
}

int fake_gateway_cstp_response(fake_gateway *g, int status, const char *headers)
{
    return send_cstp_response(g, status, headers, "\r\n");
}

int fake_gateway_cstp_cut_response(fake_gateway *g, const char *headers)
{
    int result = send_cstp_response(g, 200, headers, "");
    close_client(g);
    return result;
}

int fake_gateway_gp_tunnel_response(fake_gateway *g)
{
    return send_bytes(g, "START_TUNNEL", 12);
}

/* Exercise the real variadic trampoline with secret arguments, not a Swift
 * reimplementation of its format or classification logic. */
void fake_gateway_emit_progress(void *callbacks, int message_class, const char *secret)
{
    switch (message_class) {
    case COPENCONNECT_CONNECT_FAILED:
        copenconnect_progress(callbacks, PRG_DEBUG, "Failed to connect to %s%s%s:%s: %s\n", secret, secret, secret, secret, secret);
        break;
    case COPENCONNECT_TLS_FAILED:
        copenconnect_progress(callbacks, PRG_DEBUG, "SSL connection failure: %s\n", secret);
        break;
    case COPENCONNECT_SAML_REQUIRED:
        copenconnect_progress(callbacks, PRG_DEBUG, "SAML %s authentication is required via %s\n", secret, secret);
        break;
    case COPENCONNECT_RECONNECTING:
        copenconnect_progress(callbacks, PRG_DEBUG, "Attempting to connect to server %s%s%s:%s\n", secret, secret, secret, secret);
        break;
    case COPENCONNECT_IP_CHANGED:
        copenconnect_progress(callbacks, PRG_DEBUG, "Reconnect gave different IPv6 address (%s != %s)\n", secret, secret);
        break;
    case COPENCONNECT_SESSION_REJECTED: {
        char response[2048];
        (void)snprintf(response, sizeof(response), "HTTP/1.1 401 %s", secret);
        copenconnect_progress(callbacks, PRG_DEBUG, "Got inappropriate HTTP CONNECT response: %s\n", response);
        memset_s(response, sizeof(response), 0, sizeof(response));
        break;
    }
    default:
        copenconnect_progress(callbacks, PRG_DEBUG, "%s\n", secret);
    }
}

int fake_gateway_stop_listening(fake_gateway *g)
{
    if (g->refusal_lease < 0 || g->listener < 0) return -EINVAL;
    /* The UDP lease was acquired before the TCP listener was published.
     * Close only TCP: no close/rebind race and no non-listening TCP blackhole. */
    close(g->listener);
    g->listener = -1;
    return 0;
}

int fake_gateway_cstp_packet(fake_gateway *g, const unsigned char *packet, unsigned int bytes)
{
    if (bytes > 65535) return -EMSGSIZE;
    unsigned char header[] = {'S', 'T', 'F', 1, bytes >> 8, bytes & 255, 0, 0};
    unsigned char *frame = malloc(sizeof(header) + bytes);
    if (!frame) return -ENOMEM;
    memcpy(frame, header, sizeof(header));
    memcpy(frame + sizeof(header), packet, bytes);
    // CSTP's receiver expects header and payload in one TLS record.
    int result = send_bytes(g, (const char *)frame, sizeof(header) + bytes);
    free(frame);
    return result;
}

/* The in-tunnel phase (measurement 18's fixture DNS answers): the client
 * socket turns nonblocking, so every wait is a poll that a readable
 * `stop_fd` interrupts, including in the middle of a TLS record. */
int fake_gateway_data_phase(fake_gateway *g)
{
    if (!g->session || g->client < 0) return -ENOTCONN;
    int flags = fcntl(g->client, F_GETFL);
    if (flags < 0 || fcntl(g->client, F_SETFL, flags | O_NONBLOCK) != 0) return -errno;
    return 0;
}

/* Test seams for the in-tunnel phase only: a clock offset and a hook
 * called at two boundaries (1: a wait reported the client ready, just
 * before the receive; 2: a send's last write returned). */
void fake_gateway_test_advance_clock(fake_gateway *g, int64_t milliseconds) { atomic_fetch_add(&g->clock_offset, milliseconds); }
void fake_gateway_test_reset(fake_gateway *g) { atomic_store(&g->clock_offset, 0); atomic_store(&g->hook, NULL); }
void fake_gateway_test_set_hook(fake_gateway *g, void (*hook)(fake_gateway *g, int point)) { atomic_store(&g->hook, hook); }
static void test_point(fake_gateway *g, int point)
{
    void (*hook)(fake_gateway *, int) = atomic_load(&g->hook);
    if (hook) hook(g, point);
}

static int64_t now_milliseconds(fake_gateway *g)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000 + atomic_load(&g->clock_offset);
}

/* 0 when the client is ready, -ECANCELED when stop_fd is readable (checked
 * first), -ETIMEDOUT at the deadline. */
static int wait_client(fake_gateway *g, short events, int64_t deadline, int stop_fd)
{
    for (;;) {
        struct pollfd fds[2] = { { .fd = stop_fd, .events = POLLIN }, { .fd = g->client, .events = events } };
        int64_t left = deadline - now_milliseconds(g);
        if (left <= 0) return -ETIMEDOUT;
        int r = poll(fds, 2, left > 1000 ? 1000 : (int)left);
        if (r < 0) { if (errno == EINTR) continue; return -errno; }
        if (fds[0].revents) return -ECANCELED;
        if (fds[1].revents & (events | POLLHUP | POLLERR)) return 0;
    }
}

/* Before every TLS operation: the stop channel first, then the deadline,
 * so neither buffered TLS data nor an instantly ready socket bypasses them. */
static int stop_or_late(fake_gateway *g, int stop_fd, int64_t deadline)
{
    struct pollfd stop = { .fd = stop_fd, .events = POLLIN };
    int r;
    do { r = poll(&stop, 1, 0); } while (r < 0 && errno == EINTR);
    if (r < 0) return -errno;
    if (r > 0) return -ECANCELED;
    if (now_milliseconds(g) >= deadline) return -ETIMEDOUT;
    return 0;
}

int fake_gateway_data_recv(fake_gateway *g, unsigned char *buffer, unsigned int capacity, int timeout_ms, int stop_fd)
{
    if (!g->session || capacity == 0) return -EINVAL;
    int64_t deadline = now_milliseconds(g) + timeout_ms;
    for (;;) {
        int check = stop_or_late(g, stop_fd, deadline);
        if (check) return check;
        if (gnutls_record_check_pending(g->session) == 0) {
            int waited = wait_client(g, POLLIN, deadline, stop_fd);
            if (waited) return waited;
            /* The wait took time: check again right before receiving. */
            test_point(g, 1);
            check = stop_or_late(g, stop_fd, deadline);
            if (check) return check;
        }
        ssize_t n = gnutls_record_recv(g->session, buffer, capacity);
        if (n >= 0) return (int)n;
        if (n == GNUTLS_E_AGAIN || n == GNUTLS_E_INTERRUPTED) continue;
        if (n == GNUTLS_E_PREMATURE_TERMINATION) return 0;
        return -EPROTO;
    }
}

int fake_gateway_data_send(fake_gateway *g, const unsigned char *bytes, unsigned int count, int timeout_ms, int stop_fd)
{
    if (!g->session) return -EINVAL;
    int64_t deadline = now_milliseconds(g) + timeout_ms;
    while (count) {
        int check = stop_or_late(g, stop_fd, deadline);
        if (check) return check;
        ssize_t n = gnutls_record_send(g->session, bytes, count);
        if (n == GNUTLS_E_AGAIN || n == GNUTLS_E_INTERRUPTED) {
            int waited = wait_client(g, POLLOUT, deadline, stop_fd);
            if (waited) return waited;
            continue;
        }
        if (n <= 0) return -EPROTO;
        bytes += n;
        count -= (unsigned int)n;
    }
    /* A send that completed late, or after the stop, earns nothing. */
    test_point(g, 2);
    return stop_or_late(g, stop_fd, deadline);
}

void fake_gateway_request_client_certificate(fake_gateway *g) { g->require_client = 1; }

int fake_gateway_only_tls(fake_gateway *g, int minor)
{
    if (minor != 2 && minor != 3) return -EINVAL;
    g->priorities = minor == 2 ? "NORMAL:-VERS-ALL:+VERS-TLS1.2" : "NORMAL:-VERS-ALL:+VERS-TLS1.3";
    return 0;
}

int fake_gateway_add_rsa_certificate(fake_gateway *g)
{
    int result = gnutls_x509_privkey_init(&g->second_key);
    if (result < 0) return result;
    if ((result = gnutls_x509_privkey_generate(g->second_key, GNUTLS_PK_RSA, 2048, 0)) < 0) return result;
    if ((result = make_certificate(&g->second_cert, g->second_key, "CN=localhost", g->ca, g->ca_key, 0)) < 0) return result;
    gnutls_x509_crt_t chain[] = {g->second_cert, g->ca};
    return gnutls_certificate_set_x509_key(g->credentials, chain, 2, g->second_key);
}

/* GnuTLS sends an issuer only if the names match, and knows the names only of
 * a certificate that it has read, not of one that it has just made. */
static int read_again(gnutls_x509_crt_t *cert)
{
    gnutls_datum_t der = {0};
    gnutls_x509_crt_t copy = NULL;
    int result = gnutls_x509_crt_export2(*cert, GNUTLS_X509_FMT_DER, &der);
    if (result >= 0) result = gnutls_x509_crt_init(&copy);
    if (result >= 0) result = gnutls_x509_crt_import(copy, &der, GNUTLS_X509_FMT_DER);
    gnutls_free(der.data);
    if (result < 0) {
        if (copy) gnutls_x509_crt_deinit(copy);
        return result;
    }
    gnutls_x509_crt_deinit(*cert);
    *cert = copy;
    return 0;
}

int fake_gateway_use_intermediate(fake_gateway *g)
{
    gnutls_x509_privkey_t key = NULL;
    gnutls_x509_crt_t issuer = NULL, cert = NULL;
    gnutls_certificate_credentials_t credentials = NULL;
    int result = gnutls_x509_privkey_init(&key);
    if (result >= 0) result = gnutls_x509_privkey_generate(key, g->key_algorithm, g->key_bits, 0);
    if (result >= 0) result = make_certificate(&issuer, key, "CN=Fixture Issuer", g->ca, g->ca_key, 1);
    if (result >= 0) result = make_certificate(&cert, g->key, "CN=localhost", issuer, key, 0);
    if (result >= 0) result = finish_server_certificate(cert, issuer, key);
    if (result >= 0) result = read_again(&cert);
    if (result >= 0) result = read_again(&issuer);
    if (result >= 0) result = gnutls_certificate_allocate_credentials(&credentials);
    if (result >= 0) result = gnutls_certificate_set_x509_trust(credentials, &g->ca, 1);
    if (result >= 0) {
        gnutls_x509_crt_t chain[] = {cert, issuer};
        result = gnutls_certificate_set_x509_key(credentials, chain, 2, g->key);
    }
    if (result >= 0) {
        gnutls_certificate_free_credentials(g->credentials);
        g->credentials = credentials;
        credentials = NULL;
        result = 0;
    }
    if (credentials) gnutls_certificate_free_credentials(credentials);
    if (cert) gnutls_x509_crt_deinit(cert);
    if (issuer) gnutls_x509_crt_deinit(issuer);
    if (key) gnutls_x509_privkey_deinit(key);
    return result;
}

int fake_gateway_change_certificate(fake_gateway *g, const char *name, int64_t starts_in, int64_t ends_in)
{
    gnutls_x509_crt_t cert = NULL;
    gnutls_certificate_credentials_t credentials = NULL;
    time_t now = time(NULL);
    int result = make_certificate(&cert, g->key, "CN=localhost", g->ca, g->ca_key, 0);
    if (result >= 0) result = gnutls_x509_crt_set_activation_time(cert, now + (time_t)starts_in);
    if (result >= 0) result = gnutls_x509_crt_set_expiration_time(cert, now + (time_t)ends_in);
    if (result >= 0 && name) {
        result = gnutls_x509_crt_set_subject_alt_name(cert, GNUTLS_SAN_DNSNAME, name, (unsigned int)strlen(name), 0);
        if (result >= 0) result = gnutls_x509_crt_set_key_purpose_oid(cert, GNUTLS_KP_TLS_WWW_SERVER, 0);
        if (result >= 0) result = gnutls_x509_crt_sign2(cert, g->ca, g->ca_key, GNUTLS_DIG_SHA256, 0);
    } else if (result >= 0) {
        result = finish_server_certificate(cert, g->ca, g->ca_key);
    }
    if (result >= 0) result = gnutls_certificate_allocate_credentials(&credentials);
    if (result >= 0) result = gnutls_certificate_set_x509_trust(credentials, &g->ca, 1);
    if (result >= 0) {
        gnutls_x509_crt_t chain[] = {cert, g->ca};
        result = gnutls_certificate_set_x509_key(credentials, chain, 2, g->key);
    }
    if (result >= 0) {
        gnutls_certificate_free_credentials(g->credentials);
        g->credentials = credentials;
        credentials = NULL;
        result = 0;
    }
    if (credentials) gnutls_certificate_free_credentials(credentials);
    if (cert) gnutls_x509_crt_deinit(cert);
    return result;
}

int fake_gateway_copy_ca(const fake_gateway *g, unsigned char *buffer, unsigned int capacity)
{
    size_t size = capacity;
    int result = gnutls_x509_crt_export(g->ca, GNUTLS_X509_FMT_DER, buffer, &size);
    return result < 0 ? result : (int)size;
}

int fake_gateway_rotate_server_key(fake_gateway *g)
{
    close_client(g);
    gnutls_certificate_free_credentials(g->credentials); g->credentials = NULL;
    gnutls_x509_crt_deinit(g->cert); g->cert = NULL;
    gnutls_x509_privkey_deinit(g->key); g->key = NULL;
    int result = gnutls_x509_privkey_init(&g->key);
    if (result < 0) return result;
    if ((result = gnutls_x509_privkey_generate(g->key, g->key_algorithm, g->key_bits, 0)) < 0) return result;
    if ((result = make_certificate(&g->cert, g->key, "CN=localhost", g->ca, g->ca_key, 0)) < 0) return result;
    if ((result = gnutls_certificate_allocate_credentials(&g->credentials)) < 0) return result;
    if ((result = gnutls_certificate_set_x509_trust(g->credentials, &g->ca, 1)) < 0) return result;
    gnutls_x509_crt_t chain[] = {g->cert, g->ca};
    return gnutls_certificate_set_x509_key(g->credentials, chain, 2, g->key);
}
