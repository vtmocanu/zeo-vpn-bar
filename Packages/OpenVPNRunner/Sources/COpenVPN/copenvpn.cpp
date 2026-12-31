#include <zeo-openvpn3-defines.h>

#include <client/ovpncli.hpp>
#include <openssl/crypto.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <ctime>
#include <initializer_list>
#include <memory>
#include <string>

#include "copenvpn.h"

namespace {

using namespace openvpn;

// Stands still while the Mac sleeps, so that a sleep in the middle of a
// reconnect does not use up its time. The standard library's steady clock goes on.
struct AwakeClock {
    using duration = std::chrono::nanoseconds;
    using rep = duration::rep;
    using period = duration::period;
    using time_point = std::chrono::time_point<AwakeClock>;
    static constexpr bool is_steady = true;
    static time_point now() { return time_point(duration(static_cast<rep>(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)))); }
};

std::string text(const copenvpn_bytes &value) {
    return value.count == 0 ? std::string() : std::string(value.bytes, value.count);
}

// Our own copies only. The library makes more that nobody can reach.
void wipe(std::string &value) {
    if (!value.empty()) OPENSSL_cleanse(&value[0], value.size());
    value.clear();
}

bool starts_with(const std::string &value, const char *prefix) {
    return value.compare(0, std::strlen(prefix), prefix) == 0;
}

struct FatalEvent {
    const char *name;
    copenvpn_end end;
};

// The library's fatal events that have a meaning of their own here.
constexpr FatalEvent fatal_events[] = {
    {"AUTH_FAILED", COPENVPN_END_SIGN_IN},
    {"SESSION_EXPIRED", COPENVPN_END_SIGN_IN_AGAIN},
    {"NEED_CREDS", COPENVPN_END_SIGN_IN_AGAIN},
    {"DYNAMIC_CHALLENGE", COPENVPN_END_CHALLENGE},
    {"CERT_VERIFY_FAIL", COPENVPN_END_SERVER_CERTIFICATE},
    {"SSL_CA_MD_TOO_WEAK", COPENVPN_END_SERVER_CERTIFICATE},
    {"SSL_CA_KEY_TOO_SMALL", COPENVPN_END_SERVER_CERTIFICATE},
    {"TLS_ALERT_UNKNOWN_CA", COPENVPN_END_CLIENT_CERTIFICATE},
    {"TLS_ALERT_CERTIFICATE_EXPIRED", COPENVPN_END_CLIENT_CERTIFICATE},
    {"TLS_ALERT_CERTIFICATE_REVOKED", COPENVPN_END_CLIENT_CERTIFICATE},
    {"TLS_ALERT_BAD_CERTIFICATE", COPENVPN_END_CLIENT_CERTIFICATE},
    {"TLS_ALERT_UNSUPPORTED_CERTIFICATE", COPENVPN_END_CLIENT_CERTIFICATE},
    {"TLS_VERSION_MIN", COPENVPN_END_SERVER_TOO_OLD},
    {"TLS_ALERT_PROTOCOL_VERSION", COPENVPN_END_SERVER_TOO_OLD},
    {"TLS_SIGALG_DISALLOWED_OR_UNSUPPORTED", COPENVPN_END_SERVER_TOO_OLD},
    {"TLS_ALERT_HANDSHAKE_FAILURE", COPENVPN_END_HANDSHAKE},
    {"TLS_ALERT_MISC", COPENVPN_END_HANDSHAKE},
    {"COMPRESS_ERROR", COPENVPN_END_COMPRESSION},
    {"TUN_SETUP_FAILED", COPENVPN_END_NETWORK_SETTINGS},
    {"TUN_IFACE_CREATE", COPENVPN_END_NETWORK_SETTINGS},
    {"CLIENT_HALT", COPENVPN_END_SERVER_ENDED},
    {"INACTIVE_TIMEOUT", COPENVPN_END_SERVER_ENDED},
};

class Session final : public ClientAPI::OpenVPNClient {
  public:
    // Of all time limits.
    using Clock = AwakeClock;

    explicit Session(const copenvpn_callbacks &callbacks) : callbacks_(callbacks) {}

    copenvpn_end run(const copenvpn_options &options) {
        if (started_.exchange(true)) return COPENVPN_END_OTHER;
        ClientAPI::Config config;
        config.content = text(options.configuration);
        config.privateKeyPassword = text(options.key_passphrase);
        config.guiVersion = "zeo";
        // The library has one limit for the start and for a reconnect. Both are
        // kept here instead, in clock_tick.
        config.connTimeout = 0;
        reconnect_timeout_ = std::chrono::seconds(options.reconnect_timeout_seconds);
        silence_timeout_ = std::chrono::seconds(options.silence_timeout_seconds);
        config.compressionMode = options.allow_compression ? "asym" : "no";
        config.enableNonPreferredDCAlgorithms = options.allow_cbc;
        config.tlsVersionMinOverride = "tls_1_2";
        // OpenSSL's own level 2, for RSA keys at least 2048 bits. Without this
        // line the library lowers it to 1.
        config.tlsCertProfileOverride = "preferred";
        config.clockTickMS = 200;
        const ClientAPI::EvalConfig evaluated = eval_config(config);
        wipe(config.content);
        wipe(config.privateKeyPassword);
        if (evaluated.error) return stopped_or(COPENVPN_END_INVALID_CONFIGURATION);

        ClientAPI::ProvideCreds credentials;
        credentials.username = text(options.username);
        credentials.password = text(options.password);
        credentials.response = text(options.response);
        if (options.question.count > 0) {
            // The library sends the answer in the place of a password, and
            // would send it again until it has a token. It stops before a
            // second time only if it had a password and has forgotten it. This
            // one is never sent.
            credentials.dynamicChallengeCookie = text(options.question);
            credentials.password = "unused";
        }
        const ClientAPI::Status provided = provide_creds(credentials);
        wipe(credentials.password);
        wipe(credentials.response);
        wipe(credentials.dynamicChallengeCookie);
        if (provided.error) return stopped_or(COPENVPN_END_INVALID_CONFIGURATION);

        if (stop_requested_) return COPENVPN_END_STOPPED;
        deadline_ = Clock::now() + std::chrono::seconds(options.connect_timeout_seconds);
        answer_deadline_ = Clock::now() + std::chrono::seconds(options.answer_timeout_seconds);
        const ClientAPI::Status status = connect();
        if (ended_) return end_;
        if (stop_requested_) return COPENVPN_END_STOPPED;
        if (status.error && options.key_passphrase.count > 0
            && status.message.find("PKey::parse_pem") != std::string::npos) {
            return COPENVPN_END_KEY_PASSPHRASE;
        }
        // OpenSSL does not load an own certificate that is below its level.
        if (status.error && status.message.find("SSL_CTX_use_certificate failed") != std::string::npos) {
            return COPENVPN_END_CLIENT_CERTIFICATE;
        }
        // The library refused the configuration only when it built the client.
        return status.error ? COPENVPN_END_INVALID_CONFIGURATION : COPENVPN_END_OTHER;
    }

    // The library ignores a stop that comes before its loop runs, so the
    // request is remembered and repeated on the next tick.
    void request_stop() {
        stop_requested_ = true;
        stop();
    }

  private:
    // A stop explains whatever comes after it.
    copenvpn_end stopped_or(copenvpn_end end) const { return stop_requested_ ? COPENVPN_END_STOPPED : end; }

    // The first reason counts: what follows it is only its consequence.
    void end_with(copenvpn_end end) {
        if (!ended_) {
            ended_ = true;
            end_ = stopped_or(end);
        }
        stop();
    }

    void clock_tick() override {
        if (stop_requested_ || ended_) return stop();
        if (!end_if_late()) reconnect_if_unanswered();
    }

    // The library waits up to seven days when the file or the server says so.
    // Silence alone proves nothing: a server without pings sends nothing to a
    // tunnel that nobody uses. So it counts from a packet that went in and got
    // no sign of the server, and only while more go in.
    void reconnect_if_unanswered() {
        if (!connected_) return;
        // In 1/1024 of a second, below 0 when unknown. Only packets from the
        // server's address count, but not only those that pass its checks: the
        // library shows no time for these. A tick looks five times a second.
        const auto age = transport_stats().lastPacketReceived;
        const auto tunnel = tun_stats();
        const bool sent = tunnel.packetsOut != tunnel_sent_;
        tunnel_sent_ = tunnel.packetsOut;
        if (tunnel.packetsIn != tunnel_received_) {
            tunnel_received_ = tunnel.packetsIn;
            may_reconnect_ = true;
        }
        if (age >= 0 && age < 1024) {
            is_unanswered_ = false;
            return;
        }
        if (!sent) return;
        const auto now = Clock::now();
        if (!is_unanswered_) {
            is_unanswered_ = true;
            unanswered_since_ = now;
        } else if (may_reconnect_ && now - unanswered_since_ >= silence_timeout_) {
            is_unanswered_ = false;
            may_reconnect_ = false;
            reconnect(0);
        }
    }

    bool end_if_late() {
        // An answer that comes late, but before the next look, still counts:
        // the server works, and it has the longer limit from then on.
        const auto now = Clock::now();
        const bool unanswered = is_first_ && !answered_ && now >= answer_deadline_;
        if (connected_ || (now < deadline_ && !unanswered)) return false;
        // In a reconnect the server is known to work, so an unfinished
        // handshake is a lost server, too.
        end_with(answered_ && is_first_ ? COPENVPN_END_HANDSHAKE
                           : transport_failed_ ? COPENVPN_END_UNREACHABLE : COPENVPN_END_NO_ANSWER);
        return true;
    }

    void event(const ClientAPI::Event &event) override {
        // Each of these comes before a negotiation, never between its record
        // and its tunnel.
        if (event.name == "WAIT" || event.name == "CONNECTING" || event.name == "RECONNECTING") {
            copenvpn_record_clear(&record_);
        }
        if (event.name == "WAIT") {
            callbacks_.state(callbacks_.context, COPENVPN_STATE_WAITING);
        } else if (event.name == "CONNECTING") {
            answered_ = true;
            callbacks_.state(callbacks_.context, COPENVPN_STATE_ANSWERED);
        } else if (event.name == "CONNECTED") {
            connected_ = true;
            is_first_ = false;
            is_unanswered_ = false;
            callbacks_.state(callbacks_.context, COPENVPN_STATE_CONNECTED);
        } else if (event.name == "RECONNECTING") {
            // Also said for each further attempt, which gets no new time.
            if (connected_) {
                connected_ = false;
                answered_ = false;
                transport_failed_ = false;
                deadline_ = Clock::now() + reconnect_timeout_;
            }
            callbacks_.state(callbacks_.context, COPENVPN_STATE_RECONNECTING);
        } else if (event.name == "TRANSPORT_ERROR") {
            transport_failed_ = true;
        } else if (event.fatal) {
            for (const auto &known : fatal_events) {
                if (event.name != known.name) continue;
                if (known.end == COPENVPN_END_CHALLENGE && !ended_) {
                    callbacks_.question(callbacks_.context, event.info.data(), event.info.size());
                }
                return end_with(known.end);
            }
            end_with(COPENVPN_END_OTHER);
        }
    }

    // The library has no other way to say these things. The texts belong to the
    // pinned release; the tests against a real server fail if one changes.
    void log(const ClientAPI::LogInfo &line) override {
        const std::string &value = line.text;
        if (starts_with(value, "Rejected due to pull-filter: [cipher]")
            || starts_with(value, "Rejected due to pull-filter: [auth]")) {
            end_with(COPENVPN_END_CIPHER);
        } else if (starts_with(value, "Rejected due to pull-filter: [comp")) {
            end_with(COPENVPN_END_COMPRESSION);
        } else if (starts_with(value, "exception parsing IPv4 route")
                   || starts_with(value, "exception parsing IPv6 route")) {
            callbacks_.omitted(callbacks_.context, COPENVPN_OMITTED_ROUTE);
        } else if (starts_with(value, "exception parsing DNS settings")) {
            callbacks_.omitted(callbacks_.context, COPENVPN_OMITTED_DNS);
        } else {
            copenvpn_record_read(&record_, value.c_str());
        }
    }

    // A server can send new settings into a running connection. The library
    // then makes the tunnel again without a negotiation.
    bool tun_builder_new() override {
        if (!copenvpn_record_begin(&record_)) {
            end_with(COPENVPN_END_SETTINGS_CHANGED);
            return false;
        }
        return callbacks_.begin(callbacks_.context);
    }

    bool tun_builder_set_remote_address(const std::string &address, bool ipv6) override {
        return callbacks_.server(callbacks_.context, address.c_str(), ipv6);
    }

    bool tun_builder_add_address(const std::string &address, int prefix, const std::string &, bool ipv6, bool) override {
        return callbacks_.address(callbacks_.context, address.c_str(), prefix, ipv6);
    }

    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int) override {
        if (ipv4 || ipv6) callbacks_.default_route(callbacks_.context, ipv4, ipv6);
        return true;
    }

    // The library swallows a refused route, so the refusal is remembered.
    bool tun_builder_add_route(const std::string &address, int prefix, int, bool ipv6) override {
        return keep(callbacks_.route(callbacks_.context, address.c_str(), prefix, ipv6, false));
    }

    bool tun_builder_exclude_route(const std::string &address, int prefix, int, bool ipv6) override {
        return keep(callbacks_.route(callbacks_.context, address.c_str(), prefix, ipv6, true));
    }

    // One set of servers fits the network report. The library orders them by
    // priority; the first one that plain DNS on port 53 can reach is taken.
    bool tun_builder_set_dns_options(const DnsOptions &dns) override {
        bool taken = false;
        bool search_used = false;
        for (const auto &entry : dns.servers) {
            const DnsServer &server = entry.second;
            const bool plain = server.transport == DnsServer::Transport::Unset
                               || server.transport == DnsServer::Transport::Plain;
            // The report cannot say "only with DNSSEC", so such a server is
            // left out, not used without it.
            bool usable = plain && !taken && !server.addresses.empty() && server.dnssec != DnsServer::Security::Yes;
            for (const auto &address : server.addresses) usable = usable && (address.port == 0 || address.port == 53);
            if (!usable) {
                callbacks_.omitted(callbacks_.context, COPENVPN_OMITTED_DNS);
                continue;
            }
            taken = true;
            for (const auto &address : server.addresses) {
                if (!keep(callbacks_.dns_server(callbacks_.context, address.address.c_str()))) return false;
            }
            // A server without names of its own answers for the search domains:
            // all DNS is never sent to a VPN, so they are its only scope.
            const auto &domains = server.domains.empty() ? dns.search_domains : server.domains;
            search_used = server.domains.empty();
            for (const auto &domain : domains) {
                if (!keep(callbacks_.dns_domain(callbacks_.context, domain.domain.c_str()))) return false;
            }
        }
        // Without such a server they would be sent to one that never claimed
        // them, or to none.
        if (!search_used && !dns.search_domains.empty()) {
            callbacks_.omitted(callbacks_.context, COPENVPN_OMITTED_DOMAIN);
        }
        return true;
    }

    bool tun_builder_set_mtu(int mtu) override {
        return callbacks_.mtu(callbacks_.context, mtu);
    }

    bool tun_builder_set_session_name(const std::string &) override { return true; }

    bool tun_builder_add_proxy_bypass(const std::string &) override { return omit(COPENVPN_OMITTED_PROXY); }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return omit(COPENVPN_OMITTED_PROXY); }
    bool tun_builder_set_proxy_http(const std::string &, int) override { return omit(COPENVPN_OMITTED_PROXY); }
    bool tun_builder_set_proxy_https(const std::string &, int) override { return omit(COPENVPN_OMITTED_PROXY); }
    bool tun_builder_add_wins_server(const std::string &) override { return omit(COPENVPN_OMITTED_WINS); }

    bool tun_builder_set_allow_family(int, bool allow) override { return allow || omit(COPENVPN_OMITTED_BLOCK); }
    bool tun_builder_set_allow_local_dns(bool allow) override { return allow || omit(COPENVPN_OMITTED_BLOCK); }

    int tun_builder_establish() override {
        // No cipher known means that the library's text changed: better no
        // connection than one that nobody has checked.
        if (refused_ || ended_ || stop_requested_) return -1;
        // The time can also be over between two ticks.
        if (end_if_late()) return -1;
        copenvpn_record record;
        if (!copenvpn_record_take(&record_, &record)
            || !callbacks_.protection(callbacks_.context, record.cipher, record.digest, record.compression)) {
            end_with(COPENVPN_END_CIPHER);
            return -1;
        }
        const int descriptor = callbacks_.establish(callbacks_.context);
        if (descriptor == COPENVPN_CHANGED) {
            end_with(COPENVPN_END_SETTINGS_CHANGED);
            return -1;
        }
        return descriptor;
    }

    bool keep(bool accepted) {
        if (!accepted) refused_ = true;
        return accepted;
    }

    bool omit(copenvpn_omission what) {
        callbacks_.omitted(callbacks_.context, what);
        return true;
    }

    bool pause_on_connection_timeout() override { return false; }
    void acc_event(const ClientAPI::AppCustomControlMessageEvent &) override {}
    void external_pki_cert_request(ClientAPI::ExternalPKICertRequest &request) override { request.error = true; }
    void external_pki_sign_request(ClientAPI::ExternalPKISignRequest &request) override { request.error = true; }

    const copenvpn_callbacks callbacks_;
    std::atomic<bool> started_{false};
    std::atomic<bool> stop_requested_{false};
    // Everything below belongs to the thread that runs the connection.
    bool ended_ = false;
    copenvpn_end end_ = COPENVPN_END_OTHER;
    bool connected_ = false;
    Clock::time_point deadline_;
    // For the first connection only.
    Clock::time_point answer_deadline_;
    bool is_first_ = true;
    std::chrono::seconds reconnect_timeout_{0};
    std::chrono::seconds silence_timeout_{0};
    // The library's counts at the last tick.
    long long tunnel_sent_ = 0;
    long long tunnel_received_ = 0;
    bool is_unanswered_ = false;
    Clock::time_point unanswered_since_;
    // Once, and again only after something came out of the tunnel. A program
    // that asks a machine that is off would otherwise cause one after another.
    bool may_reconnect_ = true;
    // Since the start, or since the last connection was lost.
    bool answered_ = false;
    bool transport_failed_ = false;
    bool refused_ = false;
    copenvpn_record record_{};
};

} // namespace

struct copenvpn_session {
    explicit copenvpn_session(const copenvpn_callbacks &callbacks) : client(callbacks) {}
    Session client;
};

// No C++ exception may reach the caller.

copenvpn_session *copenvpn_create(const copenvpn_callbacks *callbacks) {
    try {
        return new copenvpn_session(*callbacks);
    } catch (...) {
        return nullptr;
    }
}

copenvpn_end copenvpn_run(copenvpn_session *session, const copenvpn_options *options) {
    try {
        return session->client.run(*options);
    } catch (...) {
        return COPENVPN_END_OTHER;
    }
}

void copenvpn_stop(copenvpn_session *session) {
    try {
        session->client.request_stop();
    } catch (...) {
        // The request is remembered, and the next tick repeats it.
    }
}

void copenvpn_free(copenvpn_session *session) {
    try {
        delete session;
    } catch (...) {
    }
}

uint64_t copenvpn_clock_nanoseconds(void) {
    return static_cast<uint64_t>(Session::Clock::now().time_since_epoch().count());
}

const char *copenvpn_library_version(void) {
    return OpenSSL_version(OPENSSL_VERSION_STRING);
}
