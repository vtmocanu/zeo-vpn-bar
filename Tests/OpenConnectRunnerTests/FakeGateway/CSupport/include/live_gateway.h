#ifndef LIVE_GATEWAY_H
#define LIVE_GATEWAY_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* TLS transport for the persistent local fixture gateway. Keys come from the
 * caller (who owns every file rule); this file only does key material, the
 * loopback listener and deadline-bounded non-blocking TLS. Every wait takes a
 * relative timeout the caller derives from its own absolute deadline, and
 * returns -ECANCELED as soon as stop_fd is readable. Results are 0 or a byte
 * count on success, otherwise a negative errno: TLS library failures are all
 * reported as -EPROTO, so callers never see library text or codes. The one
 * exception is a handshake without the required client certificate: -EACCES. */

typedef struct live_gateway_tls live_gateway_tls;
typedef struct live_gateway_conn live_gateway_conn;
typedef struct live_gateway_client live_gateway_client;

/* A new ECDSA P-256 private key as unencrypted PKCS#8 DER. */
int live_gateway_key_generate(unsigned char **der, size_t *size);
/* Zeroes, then frees, bytes returned by live_gateway_key_generate. */
void live_gateway_bytes_free(unsigned char *bytes, size_t size);

/* Imports both keys and issues a fresh CA certificate and server certificate
 * (SAN localhost and the IPv4 loopback address) valid for validity_seconds.
 * The pin is the SHA-256 of the server key's SPKI, so it depends only on the
 * server key. */
live_gateway_tls *live_gateway_tls_new(const unsigned char *server_key, size_t server_size,
                                       const unsigned char *ca_key, size_t ca_size,
                                       unsigned int validity_seconds, int *error);
const char *live_gateway_tls_pin(const live_gateway_tls *tls);
/* From now on every connection must present exactly this certificate (PEM, the
 * public part only) and prove that it has its key. Call it before the first
 * live_gateway_conn_new. */
int live_gateway_tls_require_client(live_gateway_tls *tls, const unsigned char *pem, size_t size);
void live_gateway_tls_free(live_gateway_tls *tls);

/* A non-blocking, close-on-exec TCP listener on the IPv4 loopback address.
 * Port 0 picks a free port. Returns the descriptor, or a negative errno. */
int live_gateway_listen(uint16_t port, uint16_t *bound);
/* Writes the IPv4 loopback address in dotted form; size must be >= 16. */
int live_gateway_loopback_host(char *buffer, size_t size);

/* Waits for one connection. Returns a non-blocking client descriptor. */
int live_gateway_accept(int listener, int stop_fd, int timeout_ms);

/* Takes ownership of descriptor, also on failure. */
live_gateway_conn *live_gateway_conn_new(live_gateway_tls *tls, int descriptor, int *error);
/* While these wait, connections pending on listener (if >= 0) are accepted
 * and closed at once and counted in *refused, until *refused reaches
 * refuse_limit; from then on the listener is not touched, so the caller can
 * stop listening and the rest of the backlog is never accepted. */
int live_gateway_conn_handshake(live_gateway_conn *conn, int timeout_ms, int listener, int stop_fd,
                                unsigned int refuse_limit, unsigned int *refused);
/* After the handshake: 0 when the client presented the required certificate,
 * with the SHA-256 of the certificate it sent; -EACCES for any other one. */
int live_gateway_conn_client_certificate(const live_gateway_conn *conn, unsigned char sha256[32]);
/* Returns at most size bytes (0 on end of stream). */
ssize_t live_gateway_conn_recv(live_gateway_conn *conn, void *buffer, size_t size, int timeout_ms,
                               int listener, int stop_fd, unsigned int refuse_limit, unsigned int *refused);
/* Sends all bytes; a buffer below the record size goes in one TLS record. */
int live_gateway_conn_send(live_gateway_conn *conn, const void *buffer, size_t size, int timeout_ms,
                           int stop_fd);
/* Test seam: the next count accepts that refuse a connection on the
 * listener bound to port fail with error (for example EINTR) instead. */
void live_gateway_test_inject_accept_errors(uint16_t port, int error, unsigned int count);
unsigned int live_gateway_test_injected_accept_errors_left(void);
/* Sends close_notify without waiting, then closes the descriptor. */
void live_gateway_conn_free(live_gateway_conn *conn);

/* Test client: a plain TCP connection, and a TLS client that trusts any
 * server certificate and reports the server's SPKI pin. */
int live_gateway_tcp_connect(uint16_t port, int timeout_ms);
live_gateway_client *live_gateway_client_connect(uint16_t port, int timeout_ms, int *error);
/* The same with only TLS 1.2 or 1.3; `minor` is 2 or 3. */
live_gateway_client *live_gateway_client_connect_tls(uint16_t port, int minor, int timeout_ms, int *error);
const char *live_gateway_client_peer_pin(const live_gateway_client *client);
int live_gateway_client_send(live_gateway_client *client, const void *buffer, size_t size, int timeout_ms);
ssize_t live_gateway_client_recv(live_gateway_client *client, void *buffer, size_t size, int timeout_ms);
void live_gateway_client_free(live_gateway_client *client);
#endif
