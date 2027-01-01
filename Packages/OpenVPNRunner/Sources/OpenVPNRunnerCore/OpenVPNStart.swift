import VPNCore

/// Everything one connection needs, already typed. No text of an imported file
/// is in it: each value is checked again when the configuration is written.
public struct OpenVPNStart: ~Copyable {
    /// Chosen by the helper, and the only server this connection may use.
    public var address: IPAddressLiteral
    public var port: UInt16
    public var transport: OpenVPN.Transport
    public var trust: OpenVPN.ServerTrust
    public var clientCertificate: String?
    public var clientKey: SecretBytes?
    public var clientKeyPassphrase: SecretBytes?
    public var controlKeyKind: OpenVPN.ControlKeyKind?
    public var controlKey: SecretBytes?
    public var username: String?
    public var password: SecretBytes?
    /// Sent once, with the password, which is then forgotten as well.
    public var code: SecretBytes?
    /// What the server asked in an earlier run. `code` is the answer to it, and
    /// there is no password.
    public var question: SecretBytes?
    /// For a server that names none. Nil when the profile does not know it.
    public var cipher: OpenVPN.Cipher?
    /// The user accepted the warning about AES-CBC for this profile.
    public var allowsCBC = false
    public var digest: OpenVPN.Digest = .sha1
    /// One that needs consent is set only after the user gave it.
    public var compression: OpenVPN.Compression?
    /// The profile asks for TLS 1.3. Nothing below 1.2 is ever used.
    public var requiresTLS13 = false
    public var timing = OpenVPN.Timing()
    public var tunnelMTU: UInt16?
    public var mssfix: OpenVPN.SegmentLimit?
    public var routes: [IPPrefix] = []
    public var excludedRoutes: [IPPrefix] = []
    public var dnsServers: [IPAddressLiteral] = []
    public var dnsDomains: [DNSDomain] = []
    public var forgetsPassword = false
    public var connectTimeoutSeconds: Int32 = 30
    /// Shorter, so that the app has time for another server.
    public var answerTimeoutSeconds: Int32 = 10
    /// For all attempts together after a lost connection, as in the other
    /// runner. Long enough for a change of network.
    public var reconnectTimeoutSeconds: Int32 = 60
    /// Of use without any packet of the server, also when the file or the
    /// server switches the library's own check off or makes it longer.
    public var silenceTimeoutSeconds: Int32 = 600

    public init(address: IPAddressLiteral, port: UInt16, transport: OpenVPN.Transport, trust: OpenVPN.ServerTrust) {
        self.address = address
        self.port = port
        self.transport = transport
        self.trust = trust
    }
}
