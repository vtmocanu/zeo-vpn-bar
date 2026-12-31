/// The option names that Zeo shows. In a wrong file the first word of a line
/// can be a piece of a key or a password, so no other word is ever repeated.
enum OptionNames {
    static let known: Set<String> = OptionReader.neverAllowed.union(OptionReader.notNeeded).union(OptionReader.notApplied)
        .union(OptionReader.strictChecks).union(used).union(others)

    private static let used: Set = [
        "client", "tls-client", "pull", "dev", "remote", "port", "proto", "remote-random", "connection", "cipher", "data-ciphers",
        "ncp-ciphers", "data-ciphers-fallback", "auth", "tls-version-min", "key-direction", "comp-lzo", "compress",
        "remote-cert-tls", "ns-cert-type", "remote-cert-eku", "verify-x509-name", "peer-fingerprint", "auth-user-pass",
        "auth-nocache", "static-challenge", "keepalive", "ping", "ping-restart", "reneg-sec", "tun-mtu", "mssfix", "route",
        "route-ipv6", "dhcp-option", "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12",
    ]

    /// Real options that Zeo does not know what to do with. They are refused.
    private static let others: Set = [
        "allow-compression", "allow-pull-fqdn", "allow-recursive-routing", "auth-retry", "auth-token", "bind", "block-ipv6",
        "compat-mode", "comp-noadapt", "cryptoapicert", "dev-type", "dh", "dhcp-release", "dhcp-renew", "dns", "down-pre",
        "extra-certs", "fast-io", "hand-window", "ifconfig", "ifconfig-ipv6", "ignore-unknown-option", "inactive", "ip-win32",
        "keysize", "link-mtu", "local", "lport", "mark", "mode", "mtu-disc", "mtu-test", "multihome", "ncp-disable", "nice",
        "no-iv", "no-replay", "passtos", "ping-exit", "ping-timer-rem", "pkcs11-id", "pkcs11-providers", "pull-filter",
        "push-peer-info", "rcvbuf", "redirect-private", "remote-random-hostname", "reneg-bytes", "reneg-pkts", "route-delay",
        "route-gateway", "route-method", "route-metric", "route-noexec", "route-nopull", "rport", "server", "server-poll-timeout",
        "service", "shaper", "sndbuf", "socket-flags", "tls-exit", "tls-server", "tls-timeout", "tls-version-max", "topology",
        "tran-window", "tun-ipv6", "tun-mtu-extra", "txqueuelen", "up-delay", "up-restart", "verify-client-cert",
        "windows-driver", "x509-username-field",
    ]
}
