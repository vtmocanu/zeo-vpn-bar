#include "PrivilegedLaneSupport.h"
#include <arpa/inet.h>
#include <dns.h>
#include <errno.h>
#include <netdb.h>
#include <resolv.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static unsigned word(const unsigned char *b) { return (unsigned)b[0] * 256 + b[1]; }
static int documentation_answer(const unsigned char *address, int family) {
    const unsigned char a[] = {198, 51, 100, 80}, b[] = {203, 0, 113, 80};
    if (family == AF_INET) return !memcmp(address, a, 4) ? 0 : !memcmp(address, b, 4) ? 1 : 2;
    const unsigned char v6[] = {0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    if (family == AF_INET6 && !memcmp(address, v6, 15)) return address[15] == 0x80 ? 0 : address[15] == 0x81 ? 1 : 2;
    return 2;
}
static int skip_name(const unsigned char *b, size_t n, size_t *offset) {
    for (unsigned labels = 0; labels < 128; ++labels) {
        if (*offset >= n) return -1;
        unsigned length = b[(*offset)++];
        if (!length) return 0;
        if ((length & 0xc0) == 0xc0) { if (*offset >= n) return -1; ++*offset; return 0; }
        if (length > 63 || length > n - *offset) return -1;
        *offset += length;
    }
    return -1;
}
/* Closed outcomes only; bytes and server addresses are never reported. */
int zeovpn_lane_dns_reply_outcome(const unsigned char *b, size_t n) {
    if (!b || n < 12 || n > 4096 || !(b[2] & 0x80)) return 8;
    unsigned rcode = b[3] & 15;
    if (rcode == 3) return 6;
    if (rcode == 2) return 5;
    if (rcode) return 8;
    unsigned questions = word(b + 4), answers = word(b + 6);
    if (questions > 4 || answers > 128) return 8;
    size_t offset = 12;
    for (unsigned i = 0; i < questions; ++i) {
        if (skip_name(b, n, &offset) || n - offset < 4) return 8;
        offset += 4;
    }
    int result = 7;
    for (unsigned i = 0; i < answers; ++i) {
        if (skip_name(b, n, &offset) || n - offset < 10) return 8;
        unsigned type = word(b + offset), class = word(b + offset + 2), length = word(b + offset + 8);
        offset += 10;
        if (length > n - offset) return 8;
        if (class == 1 && ((type == 1 && length == 4) || (type == 28 && length == 16))) {
            int address = documentation_answer(b + offset, type == 1 ? AF_INET : AF_INET6);
            if (address < 2) return address;
            result = 2;
        }
        offset += length;
    }
    return result;
}

int zeovpn_lane_dns_query_outcome(const unsigned char *b, size_t n) {
    if (!b || n < 12 || n > 4096 || (b[2] & 0x78)) return 8;
    if (b[2] & 0x80) return zeovpn_lane_dns_reply_outcome(b, n);
    unsigned char copy[4096];
    memcpy(copy, b, n); copy[2] |= 0x80;
    return zeovpn_lane_dns_reply_outcome(copy, n);
}

/* Measurement 18's route-slice fixture. The legacy reducers above are unchanged. */
static const unsigned char fixture_address[] = {203, 0, 113, 65};

/* The uncompressed name at *offset against dotted `name` (final dot optional),
 * ASCII case-insensitively; advances past it. 1 the same name, 0 another,
 * -1 malformed (a pointer, a bad length, no end). */
static int match_name(const unsigned char *b, size_t n, size_t *offset, const char *name) {
    const char *cursor = name;
    int same = 1;
    for (unsigned labels = 0; labels < 128; ++labels) {
        if (*offset >= n) return -1;
        unsigned length = b[(*offset)++];
        if (!length) return same && !*cursor;
        /* Over 63 covers pointers (0xc0) and the reserved label types. */
        if (length > 63 || length > n - *offset) return -1;
        if (same) {
            const char *dot = strchr(cursor, '.');
            size_t label = dot ? (size_t)(dot - cursor) : strlen(cursor);
            if (label != length || strncasecmp(cursor, (const char *)b + *offset, length)) same = 0;
            else cursor += label + (dot ? 1 : 0);
        }
        *offset += length;
    }
    return -1;
}

/* The fixture's whole reply, bound to `name`: QR set, one A/IN question for
 * exactly that name, answers only, no trailing bytes. Each answer owner is
 * the pointer to that question (offset 12) or the same name spelled out;
 * any other pointer is malformed (8). The first answer (0) only when every
 * answer is an IN A record for that name with the fixture's address; any
 * other record or owner is another answer (2); none is no answer (7). */
int zeovpn_lane_fixture_reply_outcome(const unsigned char *b, size_t n, const char *name) {
    if (!b || !name || !*name || n < 12 || n > 4096 || !(b[2] & 0x80) || (b[2] & 0x78)) return 8;
    unsigned rcode = b[3] & 15;
    if (rcode == 3) return 6;
    if (rcode == 2) return 5;
    if (rcode) return 8;
    unsigned answers = word(b + 6);
    if (word(b + 4) != 1 || word(b + 8) || word(b + 10) || answers > 128) return 8;
    size_t offset = 12;
    if (match_name(b, n, &offset, name) != 1 || n - offset < 4) return 8;
    if (word(b + offset) != 1 || word(b + offset + 2) != 1) return 8;
    offset += 4;
    int other = 0;
    for (unsigned i = 0; i < answers; ++i) {
        if (offset >= n) return 8;
        if (b[offset] & 0xc0) {
            if (n - offset < 2 || b[offset] != 0xc0 || b[offset + 1] != 12) return 8;
            offset += 2;
        } else {
            int owner = match_name(b, n, &offset, name);
            if (owner < 0) return 8;
            if (!owner) other = 1;
        }
        if (n - offset < 10) return 8;
        unsigned type = word(b + offset), class = word(b + offset + 2), length = word(b + offset + 8);
        offset += 10;
        if (length > n - offset) return 8;
        if (!(class == 1 && type == 1 && length == 4 && !memcmp(b + offset, fixture_address, 4))) other = 1;
        offset += length;
    }
    if (offset != n) return 8;
    if (!answers) return 7;
    return other ? 2 : 0;
}

/* dns_query's buffer may arrive with QR clear, as for the legacy reducer. */
int zeovpn_lane_fixture_query_outcome(const unsigned char *b, size_t n, const char *name) {
    if (!b || n < 12 || n > 4096 || (b[2] & 0x78)) return 8;
    if (b[2] & 0x80) return zeovpn_lane_fixture_reply_outcome(b, n, name);
    unsigned char copy[4096];
    memcpy(copy, b, n); copy[2] |= 0x80;
    return zeovpn_lane_fixture_reply_outcome(copy, n, name);
}

/* getaddrinfo's list: 0 only when there is one entry or more and every one is the fixture's IPv4 answer. */
int zeovpn_lane_fixture_addrinfo_outcome(const struct addrinfo *values) {
    int matched = 0, other = 0; unsigned count = 0;
    for (const struct addrinfo *value = values; value; value = value->ai_next) {
        if (++count > 256) return 2;
        if (value->ai_family == AF_INET && value->ai_addr && value->ai_addrlen >= sizeof(struct sockaddr_in)
            && !memcmp(&((const struct sockaddr_in *)value->ai_addr)->sin_addr, fixture_address, 4)) matched = 1;
        else other = 1;
    }
    return matched && !other ? 0 : 2;
}

int zeovpn_lane_dns_failure_outcome(int error) {
    return error == HOST_NOT_FOUND ? 3 : error == TRY_AGAIN ? 4 : error == NO_DATA ? 7 : 8;
}

int zeovpn_lane_network_lookup(const char *name, int method) { return zeovpn_lane_network_lookup_expecting(name, method, 0); }

int zeovpn_lane_network_lookup_expecting(const char *name, int method, int expect) {
    if (getuid() == 0 || geteuid() == 0) { errno = EPERM; return 8; }
    if (!name || !*name || strnlen(name, 256) >= 256 || method < 0 || method > 2 || expect < 0 || expect > 1) { errno = EINVAL; return 8; }
    if (method == 0) {
        struct addrinfo hints = {0}, *values = 0;
        hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
        int status = getaddrinfo(name, 0, &hints, &values);
        if (status) return status == EAI_NONAME ? 3 : status == EAI_AGAIN ? 4 : 8;
        int result = 2; unsigned count = 0;
        if (expect == 1) { result = zeovpn_lane_fixture_addrinfo_outcome(values); freeaddrinfo(values); return result; }
        for (struct addrinfo *value = values; value && ++count <= 256; value = value->ai_next) {
            const unsigned char *address = 0;
            if (value->ai_family == AF_INET && value->ai_addrlen >= sizeof(struct sockaddr_in)) address = (const unsigned char *)&((struct sockaddr_in *)value->ai_addr)->sin_addr;
            if (value->ai_family == AF_INET6 && value->ai_addrlen >= sizeof(struct sockaddr_in6)) address = (const unsigned char *)&((struct sockaddr_in6 *)value->ai_addr)->sin6_addr;
            if (address) { int outcome = documentation_answer(address, value->ai_family); if (outcome < 2) { result = outcome; break; } }
        }
        freeaddrinfo(values); return result;
    }
    unsigned char response[4096];
    int count;
    if (method == 1) {
        dns_handle_t client = dns_open(0);
        if (!client) return 8;
        struct sockaddr_storage from; uint32_t from_count = sizeof(from);
        count = dns_query(client, name, 1, 1, (char *)response, sizeof(response), (struct sockaddr *)&from, &from_count);
        dns_free(client);
    } else { count = res_query(name, 1, 1, response, sizeof(response)); }
    if (count <= 0) return zeovpn_lane_dns_failure_outcome(h_errno);
    if (expect == 1) return method == 1 ? zeovpn_lane_fixture_query_outcome(response, (size_t)count, name)
                                        : zeovpn_lane_fixture_reply_outcome(response, (size_t)count, name);
    return method == 1 ? zeovpn_lane_dns_query_outcome(response, (size_t)count)
                       : zeovpn_lane_dns_reply_outcome(response, (size_t)count);
}
