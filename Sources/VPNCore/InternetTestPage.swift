/// The page that shows whether the internet answers through a VPN (PRD #5),
/// and what counts as its answer.
public enum InternetTestPage: Equatable, Sendable {
    /// Apple's page for this. Nothing in the request names the app or the user.
    case apple
    /// An address the user entered. Its text is not known to the app.
    case own(WebsiteAddress)
    /// Switched off by the user: the traffic moves untested.
    case off

    public static let appleAddress = "http://captive.apple.com/hotspot-detect.html"
    /// What the page says. PRD #5's M1 confirms it on a real Mac before the
    /// test is switched on.
    public static let appleText = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"
    public static let bodyLimit = 4 * 1024

    /// Whether an address of the page's name can show anything: IPv4, and not
    /// one that stays out of the VPN whatever it does. Loopback, link-local,
    /// multicast and reserved addresses, the networks this Mac is on, and the
    /// VPN's own server do.
    public static func canTest(_ address: IPAddressLiteral, attached: [IPPrefix], servers: Set<IPAddressLiteral>) -> Bool {
        guard address.family == .ipv4, !servers.contains(address),
              let host = IPPrefix(rawValue: "\(address.rawValue)/32") else { return false }
        let bytes = Array(address.bytes)
        guard bytes[0] != 0, bytes[0] != 127, !(bytes[0] == 169 && bytes[1] == 254), bytes[0] < 224 else { return false }
        return !attached.contains { $0.contains(host) }
    }

    public var address: WebsiteAddress? {
        switch self {
        case .apple: try? WebsiteAddress(Self.appleAddress)
        case .own(let address): address
        case .off: nil
        }
    }

    /// A redirect or any other status is no answer, and neither is a page of
    /// Apple's that a network in between has replaced.
    public func isRightAnswer(status: Int, body: [UInt8]) -> Bool {
        guard status == 200, body.count <= Self.bodyLimit else { return false }
        switch self {
        case .apple: return Self.trimmed(body) == Array(Self.appleText.utf8)
        case .own: return true
        case .off: return false
        }
    }

    private static func trimmed(_ body: [UInt8]) -> [UInt8] {
        let space: Set<UInt8> = [0x09, 0x0A, 0x0D, 0x20]
        var bytes = body[...]
        while let first = bytes.first, space.contains(first) { bytes = bytes.dropFirst() }
        while let last = bytes.last, space.contains(last) { bytes = bytes.dropLast() }
        return Array(bytes)
    }
}
