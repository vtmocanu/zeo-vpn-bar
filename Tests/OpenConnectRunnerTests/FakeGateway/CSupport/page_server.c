#include "page_server.h"
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* More than one handshake and one short request need. */
#define PAGE_BYTES 65536
#define REQUEST_BYTES 4096
#define NAME_BYTES 256

struct page_issuer {
    gnutls_x509_privkey_t root_key, key;
    gnutls_x509_crt_t root, cert;
};

struct page_identity {
    gnutls_x509_privkey_t key;
    gnutls_x509_crt_t root, issuer, cert;
    gnutls_certificate_credentials_t credentials;
};

struct bytes {
    unsigned char data[PAGE_BYTES];
    size_t start, end;
};

struct page_connection {
    gnutls_session_t session;
    struct bytes in, out;
    enum page_stage stage;
    char name[NAME_BYTES], host[NAME_BYTES], request[REQUEST_BYTES + 1];
    size_t request_length, after_certificate, after_request;
    int failure;
};

static int make_key(gnutls_x509_privkey_t *key)
{
    int r = gnutls_x509_privkey_init(key);
    return r < 0 ? r : gnutls_x509_privkey_generate(*key, GNUTLS_PK_ECDSA, GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0);
}

static int set_key_ids(gnutls_x509_crt_t cert, gnutls_x509_crt_t issuer)
{
    unsigned char id[64];
    size_t size = sizeof(id);
    int r = gnutls_x509_crt_get_key_id(cert, 0, id, &size);
    if (r >= 0) r = gnutls_x509_crt_set_subject_key_id(cert, id, size);
    size = sizeof(id);
    if (r >= 0) r = gnutls_x509_crt_get_key_id(issuer, 0, id, &size);
    return r < 0 ? r : gnutls_x509_crt_set_authority_key_id(cert, id, size);
}

/* Everything but the signature. */
static int begin_certificate(gnutls_x509_crt_t *cert, gnutls_x509_privkey_t key, const char *dn, gnutls_x509_crt_t issuer, int is_ca)
{
    unsigned char serial[16];
    time_t now = time(NULL);
    int r = gnutls_x509_crt_init(cert);
    if (r >= 0) r = gnutls_x509_crt_set_version(*cert, 3);
    if (r >= 0) r = gnutls_rnd(GNUTLS_RND_NONCE, serial, sizeof(serial));
    if (r >= 0) {
        /* Positive, and not zero in front. */
        serial[0] = (serial[0] & 0x7f) | 1;
        r = gnutls_x509_crt_set_serial(*cert, serial, sizeof(serial));
    }
    if (r >= 0) r = gnutls_x509_crt_set_dn(*cert, dn, NULL);
    if (r >= 0) r = gnutls_x509_crt_set_key(*cert, key);
    if (r >= 0) r = gnutls_x509_crt_set_activation_time(*cert, now - 60);
    if (r >= 0) r = gnutls_x509_crt_set_expiration_time(*cert, now + 3600);
    if (r >= 0) r = gnutls_x509_crt_set_basic_constraints(*cert, is_ca, -1);
    if (r >= 0) r = gnutls_x509_crt_set_key_usage(*cert, is_ca ? GNUTLS_KEY_KEY_CERT_SIGN | GNUTLS_KEY_CRL_SIGN : GNUTLS_KEY_DIGITAL_SIGNATURE);
    return r < 0 ? r : set_key_ids(*cert, issuer ? issuer : *cert);
}

/* Signs, and reads the result again: what the library sends is what it read. */
static int sign_certificate(gnutls_x509_crt_t *cert, gnutls_x509_crt_t issuer, gnutls_x509_privkey_t issuer_key)
{
    gnutls_datum_t der = {0};
    gnutls_x509_crt_t copy = NULL;
    int r = gnutls_x509_crt_sign2(*cert, issuer ? issuer : *cert, issuer_key, GNUTLS_DIG_SHA256, 0);
    if (r >= 0) r = gnutls_x509_crt_export2(*cert, GNUTLS_X509_FMT_DER, &der);
    if (r >= 0) r = gnutls_x509_crt_init(&copy);
    if (r >= 0) r = gnutls_x509_crt_import(copy, &der, GNUTLS_X509_FMT_DER);
    gnutls_free(der.data);
    if (r < 0) {
        if (copy) gnutls_x509_crt_deinit(copy);
        return r;
    }
    gnutls_x509_crt_deinit(*cert);
    *cert = copy;
    return 0;
}

static int copy_certificate(gnutls_x509_crt_t *copy, gnutls_x509_crt_t cert)
{
    gnutls_datum_t der = {0};
    int r = gnutls_x509_crt_export2(cert, GNUTLS_X509_FMT_DER, &der);
    if (r >= 0) r = gnutls_x509_crt_init(copy);
    if (r >= 0) r = gnutls_x509_crt_import(*copy, &der, GNUTLS_X509_FMT_DER);
    gnutls_free(der.data);
    return r;
}

page_issuer *page_issuer_new(int *error)
{
    page_issuer *issuer = calloc(1, sizeof(*issuer));
    if (!issuer) { *error = -ENOMEM; return NULL; }
    int r = make_key(&issuer->root_key);
    if (r >= 0) r = make_key(&issuer->key);
    if (r >= 0) r = begin_certificate(&issuer->root, issuer->root_key, "CN=Fixture Page Root", NULL, 1);
    if (r >= 0) r = sign_certificate(&issuer->root, NULL, issuer->root_key);
    if (r >= 0) r = begin_certificate(&issuer->cert, issuer->key, "CN=Fixture Page Issuer", issuer->root, 1);
    if (r >= 0) r = sign_certificate(&issuer->cert, issuer->root, issuer->root_key);
    *error = r < 0 ? r : 0;
    if (r >= 0) return issuer;
    page_issuer_free(issuer);
    return NULL;
}

void page_issuer_free(page_issuer *issuer)
{
    if (!issuer) return;
    if (issuer->root) gnutls_x509_crt_deinit(issuer->root);
    if (issuer->cert) gnutls_x509_crt_deinit(issuer->cert);
    if (issuer->root_key) gnutls_x509_privkey_deinit(issuer->root_key);
    if (issuer->key) gnutls_x509_privkey_deinit(issuer->key);
    free(issuer);
}

static int add_access(gnutls_x509_crt_t cert, int what, const char *address)
{
    if (!address) return 0;
    gnutls_datum_t data = { (unsigned char *)address, (unsigned int)strlen(address) };
    return gnutls_x509_crt_set_authority_info_access(cert, what, &data);
}

page_identity *page_identity_new(const page_issuer *issuer, const char *name, const char *issuer_address,
                                 const char *state_address, const char *list_address, int leaves_issuer_out, int *error)
{
    page_identity *identity = calloc(1, sizeof(*identity));
    if (!identity) { *error = -ENOMEM; return NULL; }
    int r = make_key(&identity->key);
    if (r >= 0) r = copy_certificate(&identity->root, issuer->root);
    if (r >= 0) r = copy_certificate(&identity->issuer, issuer->cert);
    if (r >= 0) r = begin_certificate(&identity->cert, identity->key, "CN=Fixture Page", issuer->cert, 0);
    if (r >= 0) r = gnutls_x509_crt_set_subject_alt_name(identity->cert, GNUTLS_SAN_DNSNAME, name, (unsigned int)strlen(name), 0);
    if (r >= 0) r = gnutls_x509_crt_set_key_purpose_oid(identity->cert, GNUTLS_KP_TLS_WWW_SERVER, 0);
    if (r >= 0) r = add_access(identity->cert, GNUTLS_IA_CAISSUERS_URI, issuer_address);
    if (r >= 0) r = add_access(identity->cert, GNUTLS_IA_OCSP_URI, state_address);
    if (r >= 0 && list_address)
        r = gnutls_x509_crt_set_crl_dist_points2(identity->cert, GNUTLS_SAN_URI, list_address, (unsigned int)strlen(list_address), 0);
    if (r >= 0) r = sign_certificate(&identity->cert, issuer->cert, issuer->key);
    if (r >= 0) r = gnutls_certificate_allocate_credentials(&identity->credentials);
    if (r >= 0) {
        gnutls_x509_crt_t chain[] = { identity->cert, identity->issuer };
        r = gnutls_certificate_set_x509_key(identity->credentials, chain, leaves_issuer_out ? 1 : 2, identity->key);
    }
    *error = r < 0 ? r : 0;
    if (r >= 0) return identity;
    page_identity_free(identity);
    return NULL;
}

void page_identity_free(page_identity *identity)
{
    if (!identity) return;
    if (identity->credentials) gnutls_certificate_free_credentials(identity->credentials);
    if (identity->cert) gnutls_x509_crt_deinit(identity->cert);
    if (identity->issuer) gnutls_x509_crt_deinit(identity->issuer);
    if (identity->root) gnutls_x509_crt_deinit(identity->root);
    if (identity->key) gnutls_x509_privkey_deinit(identity->key);
    free(identity);
}

int page_identity_copy(const page_identity *identity, enum page_certificate which, unsigned char *buffer, size_t capacity)
{
    gnutls_x509_crt_t cert = which == PAGE_CERTIFICATE_ROOT ? identity->root : which == PAGE_CERTIFICATE_ISSUER ? identity->issuer : identity->cert;
    size_t size = capacity;
    int r = gnutls_x509_crt_export(cert, GNUTLS_X509_FMT_DER, buffer, &size);
    return r < 0 ? r : (int)size;
}

/* All of it or nothing. */
static int append(struct bytes *to, const void *from, size_t count)
{
    if (to->start > 0) {
        memmove(to->data, to->data + to->start, to->end - to->start);
        to->end -= to->start;
        to->start = 0;
    }
    if (count > sizeof(to->data) - to->end) return -ENOBUFS;
    memcpy(to->data + to->end, from, count);
    to->end += count;
    return 0;
}

static size_t take(struct bytes *from, void *to, size_t capacity)
{
    size_t count = from->end - from->start;
    if (count > capacity) count = capacity;
    memcpy(to, from->data + from->start, count);
    from->start += count;
    return count;
}

static ssize_t pull(gnutls_transport_ptr_t pointer, void *buffer, size_t capacity)
{
    page_connection *c = pointer;
    size_t count = take(&c->in, buffer, capacity);
    if (count > 0 || capacity == 0) return (ssize_t)count;
    gnutls_transport_set_errno(c->session, EAGAIN);
    return -1;
}

static int can_pull(gnutls_transport_ptr_t pointer, unsigned int milliseconds)
{
    (void)milliseconds;
    page_connection *c = pointer;
    return c->in.end > c->in.start;
}

static ssize_t push(gnutls_transport_ptr_t pointer, const void *bytes, size_t count)
{
    page_connection *c = pointer;
    if (append(&c->out, bytes, count) == 0) return (ssize_t)count;
    gnutls_transport_set_errno(c->session, ENOBUFS);
    return -1;
}

static int noticed(gnutls_session_t session, unsigned int type, unsigned int when, unsigned int incoming, const gnutls_datum_t *message)
{
    (void)when; (void)message;
    page_connection *c = gnutls_session_get_ptr(session);
    if (type == GNUTLS_HANDSHAKE_CLIENT_HELLO && incoming) {
        size_t size = sizeof(c->name) - 1;
        unsigned int kind = 0;
        c->stage = PAGE_STAGE_HELLO;
        if (gnutls_server_name_get(session, c->name, &size, &kind, 0) < 0 || kind != GNUTLS_NAME_DNS) size = 0;
        c->name[size] = 0;
    }
    if (type == GNUTLS_HANDSHAKE_CERTIFICATE_PKT && !incoming) c->stage = PAGE_STAGE_CERTIFICATE;
    return 0;
}

page_connection *page_connection_new(const page_identity *identity, int *error)
{
    page_connection *c = calloc(1, sizeof(*c));
    if (!c) { *error = -ENOMEM; return NULL; }
    int r = gnutls_init(&c->session, GNUTLS_SERVER | GNUTLS_NONBLOCK | GNUTLS_NO_TICKETS);
    if (r >= 0) r = gnutls_set_default_priority(c->session);
    if (r >= 0) r = gnutls_credentials_set(c->session, GNUTLS_CRD_CERTIFICATE, identity->credentials);
    *error = r < 0 ? r : 0;
    if (r < 0) {
        page_connection_free(c);
        return NULL;
    }
    gnutls_session_set_ptr(c->session, c);
    gnutls_transport_set_ptr(c->session, c);
    gnutls_transport_set_pull_function(c->session, pull);
    gnutls_transport_set_pull_timeout_function(c->session, can_pull);
    gnutls_transport_set_push_function(c->session, push);
    /* The caller keeps the time. */
    gnutls_handshake_set_timeout(c->session, 0);
    gnutls_handshake_set_hook_function(c->session, GNUTLS_HANDSHAKE_ANY, GNUTLS_HOOK_POST, noticed);
    return c;
}

void page_connection_free(page_connection *c)
{
    if (!c) return;
    if (c->session) gnutls_deinit(c->session);
    free(c);
}

/* The value of the one `Host` line, or an error. */
static int read_host(page_connection *c)
{
    static const char field[] = "\r\nHost: ";
    const char *start = strcasestr(c->request, field);
    if (!start) return -EBADMSG;
    start += sizeof(field) - 1;
    if (strcasestr(start, field)) return -EBADMSG;
    size_t length = strcspn(start, "\r\n");
    if (length >= sizeof(c->host)) return -EBADMSG;
    memcpy(c->host, start, length);
    c->host[length] = 0;
    return 0;
}

static int answer(page_connection *c)
{
    static const char text[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    int r = read_host(c);
    if (r < 0) return r;
    ssize_t sent = gnutls_record_send(c->session, text, sizeof(text) - 1);
    if (sent != (ssize_t)(sizeof(text) - 1)) return sent < 0 ? (int)sent : -EIO;
    r = gnutls_bye(c->session, GNUTLS_SHUT_WR);
    if (r < 0) return r;
    c->stage = PAGE_STAGE_ANSWERED;
    return 0;
}

static int go_on(page_connection *c)
{
    if (c->stage < PAGE_STAGE_SECURED) {
        int r;
        do { r = gnutls_handshake(c->session); } while (r == GNUTLS_E_INTERRUPTED || r == GNUTLS_E_WARNING_ALERT_RECEIVED);
        if (r == GNUTLS_E_AGAIN) return 0;
        if (r < 0) return r;
        c->stage = PAGE_STAGE_SECURED;
    }
    while (c->stage == PAGE_STAGE_SECURED) {
        size_t room = REQUEST_BYTES - c->request_length;
        if (room == 0) return -EMSGSIZE;
        ssize_t n = gnutls_record_recv(c->session, c->request + c->request_length, room);
        if (n == GNUTLS_E_INTERRUPTED || n == GNUTLS_E_WARNING_ALERT_RECEIVED) continue;
        /* The end of the client's side without a request is no error here. */
        if (n == GNUTLS_E_AGAIN || n == 0) return 0;
        if (n < 0) return (int)n;
        c->request_length += (size_t)n;
        c->request[c->request_length] = 0;
        char *end = strstr(c->request, "\r\n\r\n");
        if (!end) continue;
        c->after_request = c->request_length - (size_t)(end + 4 - c->request);
        /* Nothing behind the first request is read as a part of it. */
        end[2] = 0;
        int r = answer(c);
        if (r < 0) return r;
    }
    /* Answered: what else the client asks is counted, and gets nothing. */
    for (;;) {
        char more[1024];
        ssize_t n = gnutls_record_recv(c->session, more, sizeof(more));
        if (n == GNUTLS_E_INTERRUPTED || n == GNUTLS_E_WARNING_ALERT_RECEIVED) continue;
        if (n == GNUTLS_E_AGAIN || n == 0) return 0;
        if (n < 0) return (int)n;
        c->after_request += (size_t)n;
    }
}

int page_connection_take(page_connection *c, const unsigned char *bytes, size_t count)
{
    if (c->failure) return c->failure;
    if (c->stage >= PAGE_STAGE_CERTIFICATE) c->after_certificate += count;
    int r = append(&c->in, bytes, count);
    if (r == 0) r = go_on(c);
    c->failure = r;
    return r;
}

int page_connection_give(page_connection *c, unsigned char *buffer, size_t capacity) { return (int)take(&c->out, buffer, capacity); }
enum page_stage page_connection_stage(const page_connection *c) { return c->stage; }
const char *page_connection_name(const page_connection *c) { return c->name; }
const char *page_connection_host(const page_connection *c) { return c->host; }
size_t page_connection_bytes_after_certificate(const page_connection *c) { return c->after_certificate; }
size_t page_connection_bytes_after_request(const page_connection *c) { return c->after_request; }
