import Foundation
import StrictJSON

/// What one gateway fixture slot serves in the scoped-DNS case (PRD #4 M3
/// D2c-3): its loopback port and the DNS it pushes with `--push-dns`. The
/// fixture prints the server and domain in its readiness line, so a mismatch
/// between the fixture's values and these is caught when it starts.
public struct FixtureDNSSlot: Equatable, Sendable {
    public let name: String
    public let port: Int
    public let server: String
    public let domain: String
    /// The /31 partner of `server`, which the fixture never assigns.
    public let unusedPartner: String

    public static let a = FixtureDNSSlot(name: "A", port: 18443, server: "192.0.2.53", domain: "a.fixture.test",
                                         unusedPartner: "192.0.2.52")
    public static let b = FixtureDNSSlot(name: "B", port: 18444, server: "198.51.100.53", domain: "b.fixture.test",
                                         unusedPartner: "198.51.100.52")
    public static let all = [a, b]
}

/// One slot's readiness, as its own child printed it.
public struct FixtureSlotReady: Equatable, Sendable {
    public let slot: FixtureDNSSlot
    /// `pin-sha256:` and 44 base64 characters ending in `=`.
    public let pin: String
}

/// Reads the fixture's standard output up to both readiness lines. Lines are
/// at most `maximumLineBytes`; anything but a readiness line for a slot not
/// yet seen, with exactly the slot's port, server and domain, ends it.
public struct FixtureReadiness: Sendable {
    public static let maximumLineBytes = 1_024

    public enum Failure: Error, Equatable, Sendable {
        /// The fixture's own refusal line, with its fixed reason.
        case refused(String)
        case malformedLine
        case unexpectedLine
        case wrongSlot
        case duplicateSlot(String)
        case wrongPort(String)
        case wrongDNS(String)
        case badPin(String)
        case oversizeLine
    }

    public private(set) var ready: [String: FixtureSlotReady] = [:]
    public var isComplete: Bool { ready.count == FixtureDNSSlot.all.count }

    public init() {}

    /// Takes one line without its newline.
    public mutating func accept(_ line: [UInt8]) throws {
        guard line.count <= Self.maximumLineBytes else { throw Failure.oversizeLine }
        guard case .object(let fields) = try? StrictJSONBridge.parse(line) else { throw Failure.malformedLine }
        if Set(fields.keys) == ["caseID", "reason", "status"], case .string("fail")? = fields["status"],
           case .string(let reason)? = fields["reason"], reason.utf8.count <= 64,
           reason.utf8.allSatisfy({ $0 == UInt8(ascii: "-") || (0x61...0x7A).contains($0) }) {
            throw Failure.refused(reason)
        }
        guard Set(fields.keys) == ["dnsDomains", "dnsServers", "event", "pin", "port", "slot"],
              case .string("ready")? = fields["event"] else { throw Failure.unexpectedLine }
        guard case .string(let name)? = fields["slot"], let slot = FixtureDNSSlot.all.first(where: { $0.name == name }) else {
            throw Failure.wrongSlot
        }
        guard ready[name] == nil else { throw Failure.duplicateSlot(name) }
        guard case .number(let portToken)? = fields["port"], integerValue(from: portToken) == slot.port else {
            throw Failure.wrongPort(name)
        }
        guard case .array([.string(slot.server)])? = fields["dnsServers"],
              case .array([.string(slot.domain)])? = fields["dnsDomains"] else { throw Failure.wrongDNS(name) }
        guard case .string(let pin)? = fields["pin"], Self.isPin(pin) else { throw Failure.badPin(name) }
        ready[name] = FixtureSlotReady(slot: slot, pin: pin)
    }

    /// `pin-sha256:` then 43 base64 characters and `=`.
    public static func isPin(_ text: String) -> Bool {
        let prefix = "pin-sha256:"
        guard text.hasPrefix(prefix) else { return false }
        let body = Array(text.utf8.dropFirst(prefix.utf8.count))
        return body.count == 44 && body.last == UInt8(ascii: "=") && body.dropLast().allSatisfy { byte in
            (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte) || (0x30...0x39).contains(byte)
                || byte == UInt8(ascii: "+") || byte == UInt8(ascii: "/")
        }
    }
}
