#ifndef SERVER_KEY_LOOK_H
#define SERVER_KEY_LOOK_H

#include <stddef.h>

/* One TLS handshake that only looks at the server's certificate. Nothing here
 * sends or reads application data, and the certificate is never accepted, so
 * no HTTP request can follow. No client certificate is configured. */

#define SERVER_KEY_LOOK_CERTIFICATES 10
#define SERVER_KEY_LOOK_CERTIFICATE_BYTES 8192
#define SERVER_KEY_LOOK_CHAIN_BYTES 20480
#define SERVER_KEY_LOOK_DIGEST_BYTES 32

enum server_key_look_result {
    SERVER_KEY_LOOK_SEEN = 0,
    /* The server did not complete a TLS exchange up to its certificate. */
    SERVER_KEY_LOOK_NO_TLS = 1,
    /* There was a certificate, but it is too large, unreadable, or its key
     * could not be hashed. */
    SERVER_KEY_LOOK_UNUSABLE = 2,
    /* The handshake was completed, which must never happen. */
    SERVER_KEY_LOOK_ACCEPTED = 3
};

struct server_key_look {
    /* SHA-256 of the DER public key of the first certificate. */
    unsigned char digest[SERVER_KEY_LOOK_DIGEST_BYTES];
    /* DER certificates one after the other, the server's own first. */
    unsigned char chain[SERVER_KEY_LOOK_CHAIN_BYTES];
    size_t lengths[SERVER_KEY_LOOK_CERTIFICATES];
    unsigned int count;
    /* The chain was over its bound; only the server's certificate is here. */
    int chain_omitted;
};

/* `socket` is connected and stays the caller's. `host` is the name or address
 * literal, without brackets. `accept_certificate` is for tests only: it lets
 * the handshake complete, to prove that nothing is sent even then. */
int server_key_look(int socket, const char *host, unsigned int timeout_ms,
                    int accept_certificate, struct server_key_look *look);

/* `look->chain`, which Swift cannot see: it leaves out large C arrays. */
const unsigned char *server_key_look_chain(const struct server_key_look *look);

#endif
