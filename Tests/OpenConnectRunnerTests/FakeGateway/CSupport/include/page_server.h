#ifndef PAGE_SERVER_H
#define PAGE_SERVER_H
#include <stddef.h>
#include <stdint.h>

/* One small page over TLS, for a case inside a tunnel. No socket and no thread:
 * the caller hands over the client's bytes and takes the server's. Keys and
 * certificates are made in memory for the run and never written anywhere.
 * Results are 0 or a count, otherwise a negative errno or library code. */

typedef struct page_issuer page_issuer;
typedef struct page_identity page_identity;
typedef struct page_connection page_connection;

/* An issuer of its own, and one below it that signs the servers. */
page_issuer *page_issuer_new(int *error);
void page_issuer_free(page_issuer *issuer);

/* A certificate for `name`. Each address that is not NULL is written into it:
 * where the issuer, the state (OCSP) and the revocation list could be fetched.
 * With `leaves_issuer_out` the server sends its own certificate only. */
page_identity *page_identity_new(const page_issuer *issuer, const char *name, const char *issuer_address,
                                 const char *state_address, const char *list_address, int leaves_issuer_out, int *error);
void page_identity_free(page_identity *identity);

enum page_certificate { PAGE_CERTIFICATE_ROOT, PAGE_CERTIFICATE_ISSUER, PAGE_CERTIFICATE_SERVER };
/* The DER bytes of one of them; their number, or an error below zero. */
int page_identity_copy(const page_identity *identity, enum page_certificate which, unsigned char *buffer, size_t capacity);

enum page_stage {
    PAGE_STAGE_NEW,
    /* The client began TLS. */
    PAGE_STAGE_HELLO,
    /* The server's certificate is among the bytes to send. */
    PAGE_STAGE_CERTIFICATE,
    /* The client accepted it. */
    PAGE_STAGE_SECURED,
    /* One whole request came, and its answer is among the bytes to send. */
    PAGE_STAGE_ANSWERED
};

/* `identity` has to outlive the connection. */
page_connection *page_connection_new(const page_identity *identity, int *error);
void page_connection_free(page_connection *connection);
/* Takes all of the client's bytes and goes on as far as they allow. */
int page_connection_take(page_connection *connection, const unsigned char *bytes, size_t count);
/* Moves the server's next bytes into `buffer`; 0 when there are none now. */
int page_connection_give(page_connection *connection, unsigned char *buffer, size_t capacity);
enum page_stage page_connection_stage(const page_connection *connection);
/* The name the client asked for in TLS, and the one in its request; "" before. */
const char *page_connection_name(const page_connection *connection);
const char *page_connection_host(const page_connection *connection);
/* The client's bytes that came after the certificate was made ready. */
size_t page_connection_bytes_after_certificate(const page_connection *connection);
/* What the client sent inside TLS after the one request that was answered. */
size_t page_connection_bytes_after_request(const page_connection *connection);
#endif
