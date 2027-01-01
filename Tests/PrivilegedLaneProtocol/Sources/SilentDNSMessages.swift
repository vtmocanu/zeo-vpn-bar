import Foundation

/// PRD #4's case for a VPN whose DNS server stops answering: what the lane says
/// to the stand-in gateway, each as one progress message. The gateway answers
/// every word with a setup message that holds its ``SilentDNSTold``.
public enum SilentDNSWord: String, CaseIterable, Sendable {
    /// Take every question and answer none.
    case silent = "dns-silent"
    /// Answer again.
    case answers = "dns-answers"
    /// Only tell what was seen so far.
    case tell = "dns-tell"

    public init?(_ body: Data) {
        guard let text = String(data: body, encoding: .utf8), let word = Self(rawValue: text) else { return nil }
        self = word
    }
}

/// Everything the gateway saw since its tunnel stands.
public struct SilentDNSTold: Codable, Equatable, Sendable {
    public var isSilent = false
    /// The app's own question whether the server is there.
    public var presenceAnswered = 0
    public var presenceUnanswered = 0
    /// The first labels of the names that were asked for, each once.
    public var namesAnswered: [String] = []
    public var namesUnanswered: [String] = []
    /// Datagrams for the echo address that went back.
    public var echoed = 0
    public init() {}

    /// A case asks for a few names. More are not remembered.
    public static let maximumNames = 32
}

/// A service inside the tunnel that is no DNS server: it gives back what it
/// gets, also while the DNS server is silent.
public enum SilentDNSEcho {
    public static let address = "192.0.2.77"
    public static let port: UInt16 = 7
    public static let maximumBytes = 64
}
