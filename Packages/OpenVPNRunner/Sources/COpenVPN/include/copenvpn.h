#ifndef COPENVPN_H
#define COPENVPN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One connection through the OpenVPN library.
 *
 * The library's log lines and event texts never cross this interface: they can
 * hold server text, addresses and account names. Only the fixed codes below, the
 * network settings, a route that could not be read and the question of a server
 * do. Every callback runs on the thread that called copenvpn_prepare or
 * copenvpn_run, and every pointer is valid only during its call. */

/* Why a run ended. */
enum copenvpn_end {
    COPENVPN_END_STOPPED = 0,
    COPENVPN_END_INVALID_CONFIGURATION = 1,
    /* The address refused the connection or cannot be reached. */
    COPENVPN_END_UNREACHABLE = 2,
    /* Nothing came back. A server with another TLS key looks the same, because
     * it drops what it cannot check and never says so. Also a reconnect that
     * was answered and not finished in its time. */
    COPENVPN_END_NO_ANSWER = 3,
    COPENVPN_END_SERVER_CERTIFICATE = 4,
    COPENVPN_END_CLIENT_CERTIFICATE = 5,
    COPENVPN_END_SIGN_IN = 6,
    COPENVPN_END_CHALLENGE = 7,
    COPENVPN_END_CIPHER = 8,
    COPENVPN_END_COMPRESSION = 9,
    COPENVPN_END_SERVER_TOO_OLD = 10,
    COPENVPN_END_NETWORK_SETTINGS = 11,
    COPENVPN_END_SERVER_ENDED = 12,
    COPENVPN_END_HANDSHAKE = 13,
    COPENVPN_END_OTHER = 14,
    /* The server sent other network settings than at the start. */
    COPENVPN_END_SETTINGS_CHANGED = 15,
    /* The server wants a password or a code that may not be sent again. */
    COPENVPN_END_SIGN_IN_AGAIN = 16,
    COPENVPN_END_KEY_PASSPHRASE = 17,
    /* The server keeps a range out of the VPN that could not be read. */
    COPENVPN_END_UNREAD_EXCLUSION = 18
};

enum copenvpn_state {
    COPENVPN_STATE_WAITING = 0,
    COPENVPN_STATE_ANSWERED = 1,
    COPENVPN_STATE_CONNECTED = 2,
    COPENVPN_STATE_RECONNECTING = 3
};

/* The settings differ from those that the tunnel was made with. */
#define COPENVPN_CHANGED (-2)
/* Without an exclusion that could not be read, traffic would go the wrong way. */
#define COPENVPN_UNREAD_EXCLUSION (-3)

/* What the server sent and the library or this interface left out. */
enum copenvpn_omission {
    COPENVPN_OMITTED_DNS = 1,
    COPENVPN_OMITTED_PROXY = 2,
    COPENVPN_OMITTED_WINS = 3,
    COPENVPN_OMITTED_DOMAIN = 4,
    /* The wish to block IPv4, IPv6 or DNS outside the VPN. */
    COPENVPN_OMITTED_BLOCK = 5
};

/* A route that the library could not read. The texts are the server's, cut and
 * without characters that cannot be printed. */
struct copenvpn_unread_route {
    bool is_ipv6;
    /* The server wants this range outside the VPN. */
    bool excluded;
    /* An IPv4 exclusion with exactly this address and mask, at most with a
     * metric behind it. False when a word could be missing or hold more. */
    bool plain;
    char address[280];
    /* Of an IPv4 route. */
    char mask[280];
};

/* A callback that returns bool ends the attempt with
 * COPENVPN_END_NETWORK_SETTINGS when it returns false. */
struct copenvpn_callbacks {
    void *context;
    void (*state)(void *context, enum copenvpn_state state);
    /* The start of one set of network settings. The calls up to `establish`
     * belong to it. */
    bool (*begin)(void *context);
    bool (*server)(void *context, const char *address, bool ipv6);
    bool (*address)(void *context, const char *address, int prefix, bool ipv6);
    bool (*route)(void *context, const char *address, int prefix, bool ipv6, bool exclude);
    void (*default_route)(void *context, bool ipv4, bool ipv6);
    bool (*dns_server)(void *context, const char *address);
    bool (*dns_domain)(void *context, const char *domain);
    bool (*mtu)(void *context, int mtu);
    void (*omitted)(void *context, enum copenvpn_omission what);
    void (*unread_route)(void *context, const struct copenvpn_unread_route *route);
    /* The cipher, digest and compression in use, as the library names them. An
     * empty digest means that the cipher needs none, and an empty compression
     * that there is no compression frame. */
    bool (*protection)(void *context, const char *cipher, const char *digest, const char *compression);
    /* Returns a descriptor that the library then owns and closes, -1 for
     * settings that cannot be used, COPENVPN_CHANGED or
     * COPENVPN_UNREAD_EXCLUSION. Each packet on the descriptor has the
     * four-byte header of a macOS utun. */
    int (*establish)(void *context);
    /* Before the run ends with COPENVPN_END_CHALLENGE: what the server asks,
     * `CRV1:` and what follows. It stands for the password, so it is a secret. */
    void (*question)(void *context, const char *bytes, size_t count);
};

struct copenvpn_bytes {
    const char *bytes;
    size_t count;
};

struct copenvpn_options {
    struct copenvpn_bytes configuration;
    struct copenvpn_bytes username;
    struct copenvpn_bytes password;
    /* A one-time code. The configuration then has auth-nocache, so that the
     * library sends it once: when the server asks again and has given no token,
     * the run ends with COPENVPN_END_SIGN_IN_AGAIN. */
    struct copenvpn_bytes response;
    /* What `question` gave in an earlier run. `response` is then the answer to
     * it, `password` is not used, and auth-nocache is needed as well. */
    struct copenvpn_bytes question;
    struct copenvpn_bytes key_passphrase;
    /* AES-CBC, for this connection only. BF-CBC and DES cannot be allowed. */
    bool allow_cbc;
    /* Unpacks what the server compressed. Nothing is ever compressed here. */
    bool allow_compression;
    /* None of these limits counts the time that the Mac sleeps.
     * From the start to the first connection. */
    int connect_timeout_seconds;
    /* From the start to the first answer of the server. */
    int answer_timeout_seconds;
    /* From the loss of a connection to the next one, over all attempts. */
    int reconnect_timeout_seconds;
    /* Above 0. When the tunnel is used for so long without any packet from the
     * server, the connection is made again, whatever the configuration or the
     * server says about it. Not a second time before something came through. */
    int silence_timeout_seconds;
};

typedef struct copenvpn_session copenvpn_session;

/* NULL when memory or the library's setup fails. */
copenvpn_session *copenvpn_create(const struct copenvpn_callbacks *callbacks);

/* Gives the library everything that it needs, and opens no connection. Nothing
 * that the options point to is used after the return, so the caller can wipe it
 * before the run. Works once for each session: a second call changes nothing and
 * returns false. Options that cannot be used are told by copenvpn_run. */
bool copenvpn_prepare(copenvpn_session *session, const struct copenvpn_options *options);

/* Blocks until the connection ended. Works once, after copenvpn_prepare has
 * returned true: any other call changes nothing and returns COPENVPN_END_OTHER. After an earlier
 * copenvpn_stop it opens no connection. */
enum copenvpn_end copenvpn_run(copenvpn_session *session);

/* From any thread, before or during the run, any number of times. */
void copenvpn_stop(copenvpn_session *session);

/* After copenvpn_run has returned, and when no copenvpn_stop can follow. */
void copenvpn_free(copenvpn_session *session);

/* The clock of the time limits, for the tests. */
uint64_t copenvpn_clock_nanoseconds(void);

const char *copenvpn_library_version(void);

/* Finds a server that is used in vain. Silence alone proves nothing: a server
 * without pings sends nothing to a tunnel that nobody uses. */
struct copenvpn_watch {
    long long heard_at;
    long long received;
    long long sent;
    long long delivered;
    /* Something was sent since the server was last heard. */
    bool is_used;
    uint64_t used_since;
    /* Something was sent after the limit, too. Its answer is waited for. */
    bool is_due;
    uint64_t due_since;
    /* Not again before something came out of the tunnel: a program that asks a
     * machine that is off would otherwise cause one after another. */
    bool has_reconnected;
};

/* The times are in nanoseconds of copenvpn_clock_nanoseconds. */
struct copenvpn_look {
    uint64_t now;
    uint64_t limit;
    uint64_t last_wait;
    /* When the last packet came from the server, in 1/1024 of a second of the
     * wall clock, which can be set back. 0 when it is not known. It differs a
     * little from look to look for the same packet. */
    long long heard_at;
    /* Count of the packets from anywhere. */
    long long received;
    /* Counts of the packets that went into the tunnel and came out of it. */
    long long sent;
    long long delivered;
};

#define COPENVPN_SAME_PACKET 8

void copenvpn_watch_connected(struct copenvpn_watch *watch);
/* True when the connection has to be made again. */
bool copenvpn_watch_look(struct copenvpn_watch *watch, const struct copenvpn_look *look);

/* What one negotiation agreed on, read from the library's log because it says
 * so nowhere else. A record is good for one tunnel only: `take` empties it, so
 * a later negotiation without a readable record of its own gets no tunnel. */
struct copenvpn_record {
    bool complete;
    /* This negotiation already has its tunnel. */
    bool taken;
    char cipher[32];
    char digest[32];
    char compression[32];
};

void copenvpn_record_clear(struct copenvpn_record *record);
/* True when the line is such a record, readable or not. It replaces the old one. */
bool copenvpn_record_read(struct copenvpn_record *record, const char *line);
/* False when this negotiation already has a tunnel. Then the server changes the
 * settings of a running connection. */
bool copenvpn_record_begin(const struct copenvpn_record *record);
/* False when there is no complete record. */
bool copenvpn_record_take(struct copenvpn_record *record, struct copenvpn_record *taken);

/* True when the line of the library's log is about a route that it could not
 * read. It repeats the server's line there, each word in brackets. */
bool copenvpn_unread_route_read(struct copenvpn_unread_route *route, const char *line);

#ifdef __cplusplus
}
#endif

#endif
