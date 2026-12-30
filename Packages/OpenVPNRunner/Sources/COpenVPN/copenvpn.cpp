#include <zeo-openvpn3-defines.h>

#include <client/ovpncli.hpp>
#include <openssl/crypto.h>

#include <atomic>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <string>

#include "copenvpn.h"

namespace {

using namespace openvpn;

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

// The word after `label`, up to a comma or the end of the line. False when the
// label is missing.
bool word_after(const std::string &value, const char *label, std::string &word) {
    const auto at = value.find(label);
    if (at == std::string::npos) return false;
    const auto start = at + std::strlen(label);
    word = value.substr(start, value.find_first_of(",\r\n", start) - start);
    return true;
}

struct FatalEvent {
    const char *name;
    copenvpn_end end;
};

// The library's fatal events that have a meaning of their own here.
constexpr FatalEvent fatal_events[] = {
    {"AUTH_FAILED", COPENVPN_END_SIGN_IN},
    {"SESSION_EXPIRED", COPENVPN_END_SIGN_IN},
    {"NEED_CREDS", COPENVPN_END_SIGN_IN},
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
    explicit Session(const copenvpn_callbacks &callbacks) : callbacks_(callbacks) {}

    copenvpn_end run(const copenvpn_options &options) {
        ClientAPI::Config config;
        config.content = text(options.configuration);
        config.privateKeyPassword = text(options.key_passphrase);
        config.guiVersion = "zeo";
        config.connTimeout = options.connect_timeout_seconds;
        config.compressionMode = options.allow_compression ? "asym" : "no";
        config.enableNonPreferredDCAlgorithms = options.allow_cbc;
        config.tlsVersionMinOverride = "tls_1_2";
        config.clockTickMS = 200;
        const ClientAPI::EvalConfig evaluated = eval_config(config);
        wipe(config.content);
        wipe(config.privateKeyPassword);
        if (evaluated.error) return COPENVPN_END_INVALID_CONFIGURATION;

        ClientAPI::ProvideCreds credentials;
        credentials.username = text(options.username);
        credentials.password = text(options.password);
        credentials.response = text(options.response);
        const ClientAPI::Status provided = provide_creds(credentials);
        wipe(credentials.password);
        wipe(credentials.response);
        if (provided.error) return COPENVPN_END_INVALID_CONFIGURATION;

        const ClientAPI::Status status = connect();
        if (ended_) return end_;
        if (stop_requested_) return COPENVPN_END_STOPPED;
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
    // The first reason counts: what follows it is only its consequence.
    void end_with(copenvpn_end end) {
        if (!ended_) {
            ended_ = true;
            end_ = end;
        }
        stop();
    }

    void clock_tick() override {
        if (stop_requested_ || ended_) stop();
    }

    void event(const ClientAPI::Event &event) override {
        if (event.name == "WAIT") {
            callbacks_.state(callbacks_.context, COPENVPN_STATE_WAITING);
        } else if (event.name == "CONNECTING") {
            answered_ = true;
            callbacks_.state(callbacks_.context, COPENVPN_STATE_ANSWERED);
        } else if (event.name == "CONNECTED") {
            callbacks_.state(callbacks_.context, COPENVPN_STATE_CONNECTED);
        } else if (event.name == "RECONNECTING") {
            callbacks_.state(callbacks_.context, COPENVPN_STATE_RECONNECTING);
        } else if (event.name == "TRANSPORT_ERROR") {
            transport_failed_ = true;
        } else if (event.name == "CONNECTION_TIMEOUT") {
            end_with(answered_ ? COPENVPN_END_HANDSHAKE
                               : transport_failed_ ? COPENVPN_END_UNREACHABLE : COPENVPN_END_NO_ANSWER);
        } else if (event.fatal) {
            for (const auto &known : fatal_events) {
                if (event.name == known.name) return end_with(known.end);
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
        } else if (starts_with(value, "PROTOCOL OPTIONS:")) {
            cipher_.clear();
            digest_.clear();
            compression_.clear();
            word_after(value, "data channel: cipher ", cipher_);
            word_after(value, ", digest ", digest_);
            word_after(value, "  compress: ", compression_);
        }
    }

    bool tun_builder_new() override {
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
        for (const auto &entry : dns.servers) {
            const DnsServer &server = entry.second;
            const bool plain = server.transport == DnsServer::Transport::Unset
                               || server.transport == DnsServer::Transport::Plain;
            bool usable = plain && !taken && !server.addresses.empty();
            for (const auto &address : server.addresses) usable = usable && (address.port == 0 || address.port == 53);
            if (!usable) {
                callbacks_.omitted(callbacks_.context, COPENVPN_OMITTED_DNS);
                continue;
            }
            taken = true;
            for (const auto &address : server.addresses) {
                if (!keep(callbacks_.dns_server(callbacks_.context, address.address.c_str()))) return false;
            }
            for (const auto &domain : server.domains) {
                if (!keep(callbacks_.dns_domain(callbacks_.context, domain.domain.c_str()))) return false;
            }
        }
        for (const auto &domain : dns.search_domains) {
            if (!keep(callbacks_.dns_domain(callbacks_.context, domain.domain.c_str()))) return false;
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

    int tun_builder_establish() override {
        // No cipher known means that the library's text changed: better no
        // connection than one that nobody has checked.
        if (refused_ || ended_ || stop_requested_) return -1;
        if (cipher_.empty()
            || !callbacks_.protection(callbacks_.context, cipher_.c_str(), digest_.c_str(), compression_.c_str())) {
            end_with(COPENVPN_END_CIPHER);
            return -1;
        }
        return callbacks_.establish(callbacks_.context);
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
    std::atomic<bool> stop_requested_{false};
    // Everything below belongs to the thread that runs the connection.
    bool ended_ = false;
    copenvpn_end end_ = COPENVPN_END_OTHER;
    bool answered_ = false;
    bool transport_failed_ = false;
    bool refused_ = false;
    std::string cipher_;
    std::string digest_;
    std::string compression_;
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

const char *copenvpn_library_version(void) {
    return OpenSSL_version(OPENSSL_VERSION_STRING);
}
