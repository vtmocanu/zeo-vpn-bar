import Foundation

/// The servers that PRD #138's root case wants behind one stand-in gateway.
/// An address without one gets no answer at all.
public struct WebsiteCheckServers: Codable, Equatable, Sendable {
    public struct Server: Codable, Equatable, Sendable {
        public enum Behaviour: String, Codable, CaseIterable, Sendable {
            case page
            /// Its certificate's issuer is not sent along.
            case pageWithoutIssuer
            /// Takes a connection, and says nothing in it.
            case silent
            /// Answers nobody: only its certificate is used, for a control.
            case certificateOnly
        }

        public let address: String
        public let behaviour: Behaviour
        /// The name in its certificate.
        public let name: String
        /// The addresses inside the certificate: for a missing issuer, for the
        /// certificate's state, for a list of revoked ones. Nil is not written.
        public var issuer: String?, state: String?, list: String?

        public init(_ behaviour: Behaviour, at address: String, name: String, issuer: String? = nil, state: String? = nil, list: String? = nil) {
            (self.behaviour, self.address, self.name) = (behaviour, address, name)
            (self.issuer, self.state, self.list) = (issuer, state, list)
        }
    }

    public static let domain = ".example.test", maximumServers = 8
    public let servers: [Server]

    public init(_ servers: [Server]) { self.servers = servers }

    /// Only the case's own addresses and names, each address once.
    public var isValid: Bool {
        (1...Self.maximumServers).contains(servers.count) && Set(servers.map(\.address)).count == servers.count && servers.allSatisfy { server in
            let label = server.name.hasSuffix(Self.domain) ? server.name.dropLast(Self.domain.count) : ""
            return Self.isOfTheCase(server.address) && (1...40).contains(label.utf8.count)
                && label.utf8.allSatisfy { (48...57).contains($0) || (97...122).contains($0) || $0 == 45 }
                && [server.issuer, server.state, server.list].allSatisfy { $0.map(Self.isFetch) ?? true }
        }
    }

    public static func bytes(_ address: String) -> [UInt8]? {
        let parts = address.split(separator: ".", omittingEmptySubsequences: false).map { UInt8($0) }
        let bytes = parts.compactMap { $0 }
        return bytes.count == 4 && parts.count == 4 && bytes.map(String.init).joined(separator: ".") == address ? bytes : nil
    }

    private static func isOfTheCase(_ address: String) -> Bool { bytes(address).map(WebsiteCheckReader.isOfTheCase) ?? false }

    /// `http://ADDRESS/WORD`: a number, so that no name is looked up for it.
    private static func isFetch(_ text: String) -> Bool {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        return parts.count == 4 && parts[0] == "http:" && parts[1].isEmpty && isOfTheCase(String(parts[2]))
            && !parts[3].isEmpty && parts[3].utf8.allSatisfy { (97...122).contains($0) }
    }
}

/// What the gateway tells about each server with a certificate once its tunnel
/// stands, one message each, in the order of ``WebsiteCheckServers/servers``. No
/// key leaves its process.
public struct WebsiteCheckCertificates: Codable, Equatable, Sendable {
    public let address: String
    public let root: Data, issuer: Data, server: Data

    public init(address: String, root: Data, issuer: Data, server: Data) {
        (self.address, self.root, self.issuer, self.server) = (address, root, issuer, server)
    }
}

/// What one of the servers saw. Sent only after its own packets were.
public struct WebsiteCheckReport: Codable, Equatable, Sendable {
    public enum Event: String, Codable, CaseIterable, Sendable {
        case opened, began, hello, certificateArrived, afterCertificate, certificateAccepted
        case request, afterRequest, more, repeated, clientFinished, reset, closed, failed, refused
    }

    public let address: String
    public let event: Event
    /// The name in TLS or in `Host`, a number of bytes, or a reason.
    public let detail: String
    /// The client's bytes that this connection had taken by then.
    public let taken: Int

    /// Room for the address, the longest event and the marks around them, in one
    /// progress message. A longer detail is cut, so it cannot be taken for a good one.
    public static let maximumDetail = 100

    public init(address: String, event: Event, detail: String = "", taken: Int = 0) {
        (self.address, self.event, self.taken) = (address, event, taken)
        // A client can name anything. Only plain letters go on.
        let plain = detail.utf8.map { (45...58).contains($0) || (65...90).contains($0) || (97...122).contains($0) ? $0 : UInt8(ascii: "?") }
        self.detail = String(decoding: plain.prefix(Self.maximumDetail), as: UTF8.self)
    }
}
