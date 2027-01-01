/// What an OpenVPN runner says about its connection beside the fixed events and
/// exit codes that every runner has. Each note is one fixed diagnostic line, so
/// it holds no text of a server, and the app reads it back as this type.
public enum OpenVPNNote: String, CaseIterable, Sendable {
    /// A route that is too wide to be applied, and no clear offer to carry all
    /// traffic. Such an offer is in the metadata.
    case wideRoute = "openvpn: a very wide route was left out"
    /// Only beside `wideRoute` or an offer: no route that is applied but the
    /// one to the VPN's own network.
    case noOtherRoute = "openvpn: the server sends no other route that is used"
    case unreadableRoute = "openvpn: a route of the server could not be read"
    case otherSettingsLeftOut = "openvpn: proxy or WINS settings were left out"
    /// The server wants IPv4, IPv6 or DNS outside the VPN blocked.
    case blockingLeftOut = "openvpn: the wish to block other traffic was left out"
    /// AES-CBC is in use. Old, not broken.
    case oldCipher = "openvpn: the connection uses AES-CBC"
    case compression = "openvpn: the server may compress"

    // Why it ended.
    case invalidConfiguration = "openvpn: ended, the settings are not usable"
    case unreachable = "openvpn: ended, the server cannot be reached"
    /// Nothing came back. A wrong TLS key looks the same.
    case noAnswer = "openvpn: ended, the server did not answer"
    /// It did answer before, so it may have got the sign-in. The two above mean
    /// that nothing came back in the whole run.
    case serverLost = "openvpn: ended, the server does not answer any more"
    case serverCertificate = "openvpn: ended, the server's certificate was not accepted"
    case clientCertificate = "openvpn: ended, the client certificate was not accepted"
    case signInRejected = "openvpn: ended, the sign-in was rejected"
    /// The server wants the password or a code once more, and what the user
    /// entered for this connection may not be sent again.
    case signInNeeded = "openvpn: ended, a new sign-in is needed"
    case keyPassphrase = "openvpn: ended, the passphrase does not open the key"
    case challenge = "openvpn: ended, the server asks for an answer"
    case noCommonCipher = "openvpn: ended, no common cipher"
    case serverCompression = "openvpn: ended, the server demands compression"
    case serverTooOld = "openvpn: ended, the server is too old"
    case invalidNetworkSettings = "openvpn: ended, the network settings are not valid"
    /// The range is left in the private channel: it is text of the server.
    case unreadableExclusion = "openvpn: ended, an excluded range could not be read"
    case settingsChanged = "openvpn: ended, the network settings changed"
    case endedByServer = "openvpn: ended by the server"
    case handshake = "openvpn: ended, the handshake failed"
    case other = "openvpn: ended for another reason"
}
