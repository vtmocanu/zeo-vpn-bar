#ifndef FAKE_GATEWAY_H
#define FAKE_GATEWAY_H
#include <stdint.h>

typedef struct fake_gateway fake_gateway;
/* Every server has a freshly generated key and certificate in memory only. */
fake_gateway *fake_gateway_new(int *error);
fake_gateway *fake_gateway_new_rsa(int *error);
fake_gateway *fake_gateway_new_with_refusal_lease(int *error);
uint64_t fake_gateway_keygen_microseconds(const fake_gateway *gateway);
uint16_t fake_gateway_port(const fake_gateway *gateway);
const char *fake_gateway_host(const fake_gateway *gateway);
const char *fake_gateway_pin(const fake_gateway *gateway);
/* Blocking, with finite accept/handshake/read timeouts. One owner thread. */
int fake_gateway_read_request(fake_gateway *gateway);
/* 1 when the client has closed its side, also when bytes are left to read. */
int fake_gateway_client_closing(const fake_gateway *gateway);
/* 1 when the client has closed or reset the connection and nothing is left to read. */
int fake_gateway_client_left(const fake_gateway *gateway);
/* 1 when the connection of the last read has begun a TLS handshake. */
int fake_gateway_saw_client_hello(const fake_gateway *gateway);
/* From now on a read first looks whether the peer left without sending a byte. */
void fake_gateway_watch_unsent(fake_gateway *gateway);
/* 1 when the connection of the last read was closed before it sent a byte, and that is watched. */
int fake_gateway_closed_without_a_byte(const fake_gateway *gateway);
/* 0 when a connection waits to be taken, -ETIMEDOUT when none comes. Takes nothing. */
int fake_gateway_wait_next_client(fake_gateway *gateway, int timeout_ms);
int fake_gateway_request_contains(const fake_gateway *gateway, const char *text);
unsigned int fake_gateway_request_bytes(const fake_gateway *gateway);
int fake_gateway_wait_client_gone(fake_gateway *g);
void fake_gateway_close_connection(fake_gateway *gateway);
int fake_gateway_ca_trusted(const fake_gateway *gateway);
/* Generates an encrypted PKCS#12 fixture and enables required client TLS. */
int fake_gateway_require_identity(fake_gateway *gateway, const char *path, const char *passphrase);
/* Legacy 3DES bags / SHA1 MAC. Use RSA fixtures for macOS import controls.
 * Kept separate so existing PBES2 runner fixtures retain their exact export. */
int fake_gateway_require_legacy_identity(fake_gateway *gateway, const char *path, const char *passphrase);
int fake_gateway_client_authenticated(const fake_gateway *gateway);
/* 1 once a client sent any certificate, accepted or not. */
int fake_gateway_client_certificate_seen(const fake_gateway *gateway);
/* A monitor accepts and immediately closes TCP connections, without TLS.
 * Used only on a gateway with no scripted worker. Stop joins the monitor. */
int fake_gateway_monitor_start(fake_gateway *gateway);
int fake_gateway_monitor_stop(fake_gateway *gateway);
unsigned int fake_gateway_connections(const fake_gateway *gateway);
int fake_gateway_accept_without_tls(fake_gateway *gateway);
int fake_gateway_cstp_response(fake_gateway *gateway, int status, const char *headers);
/* The same without the empty line at the end; then the connection closes. */
int fake_gateway_cstp_cut_response(fake_gateway *gateway, const char *headers);
int fake_gateway_cstp_packet(fake_gateway *gateway, const unsigned char *packet, unsigned int bytes);
int fake_gateway_gp_tunnel_response(fake_gateway *gateway);
int fake_gateway_stop_listening(fake_gateway *gateway);
void fake_gateway_emit_progress(void *callbacks, int message_class, const char *secret);
int fake_gateway_stage(const fake_gateway *gateway);
/* The next connection sees another key; fake_gateway_pin keeps the first. */
int fake_gateway_rotate_server_key(fake_gateway *gateway);
/* Asks for a client certificate; a client without one is refused. */
void fake_gateway_request_client_certificate(fake_gateway *gateway);
/* Offers only TLS 1.2 or 1.3; `minor` is 2 or 3. */
int fake_gateway_only_tls(fake_gateway *gateway, int minor);
/* A second certificate with an RSA key, beside the ECDSA one. */
int fake_gateway_add_rsa_certificate(fake_gateway *gateway);
/* The same key with a certificate from an intermediate, which is sent too.
 * Without this the server sends only its own certificate. */
int fake_gateway_use_intermediate(fake_gateway *gateway);
/* The same key and issuer with another certificate: valid from and until so
 * many seconds from now, and for `name` only, or as before when it is NULL. */
int fake_gateway_change_certificate(fake_gateway *gateway, const char *name, int64_t starts_in, int64_t ends_in);
/* The root's DER bytes; returns their number, or an error below zero. */
int fake_gateway_copy_ca(const fake_gateway *gateway, unsigned char *buffer, unsigned int capacity);
int fake_gateway_respond(fake_gateway *gateway, const char *xml);
int fake_gateway_respond_status(fake_gateway *gateway, int status, const char *body);
/* Names no length: the end of the connection is the end of the body. */
int fake_gateway_respond_until_close(fake_gateway *gateway, const char *body);
/* In-tunnel phase: nonblocking client; each wait also watches stop_fd.
 * recv returns bytes, 0 at end of stream, -ECANCELED on stop, -ETIMEDOUT. */
int fake_gateway_data_phase(fake_gateway *gateway);
int fake_gateway_data_recv(fake_gateway *gateway, unsigned char *buffer, unsigned int capacity, int timeout_ms, int stop_fd);
/* Test seams for the in-tunnel phase of this gateway: a clock offset, and a hook at point 1
 * (ready, before the receive) and point 2 (after a send's last write). */
void fake_gateway_test_advance_clock(fake_gateway *gateway, int64_t milliseconds);
void fake_gateway_test_set_hook(fake_gateway *gateway, void (*hook)(fake_gateway *gateway, int point));
void fake_gateway_test_reset(fake_gateway *gateway);
int fake_gateway_data_send(fake_gateway *gateway, const unsigned char *bytes, unsigned int count, int timeout_ms, int stop_fd);
void fake_gateway_free(fake_gateway *gateway);
#endif
