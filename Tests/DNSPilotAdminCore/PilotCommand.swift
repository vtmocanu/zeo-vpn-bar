import Darwin
import FixtureDNSRecord
import Foundation

/// The administrator's command, apart from the terminal and the clock: what
/// it prints, asks and writes. Runs as root through `sudo`; approvals are
/// bound to the user who ran `sudo`.
public struct PilotCommand {
    public static let usage = "usage: dns-pilot-admin arm | status | approve [--days 1-30] | revoke"

    public let rootPath: String
    public let owner: uid_t
    public let uid: UInt32
    public let now: () -> Int64
    /// Whether a person reads the output and types the answer: a terminal
    /// on both sides. Nothing is approved without it.
    public let interactive: Bool
    public let print: (String) -> Void
    /// The user's typed answer; nil at end of input.
    public let ask: (String) -> String?

    public init(rootPath: String, owner: uid_t, uid: UInt32, now: @escaping () -> Int64, interactive: Bool, print: @escaping (String) -> Void,
                ask: @escaping (String) -> String?) {
        self.rootPath = rootPath; self.owner = owner; self.uid = uid; self.now = now; self.interactive = interactive; self.print = print; self.ask = ask
    }

    /// Zero only when the command did what was asked.
    public func run(_ arguments: [String]) -> Int32 {
        do {
            switch arguments.first {
            case "arm" where arguments.count == 1:
                _ = try PilotStore.open(rootPath: rootPath, owner: owner, create: true)
                print("Ready. Connect each VPN once in the app, then run approve.")
                return 0
            case "status" where arguments.count == 1:
                return try status()
            case "revoke" where arguments.count == 1:
                try PilotStore.open(rootPath: rootPath, owner: owner).revoke()
                print("Approval withdrawn. A connected VPN may still be removing its DNS: check in the app that it no longer shows DNS configured or cleanup pending.")
                return 0
            case "approve":
                guard let days = Self.days(Array(arguments.dropFirst())) else { break }
                return try approve(days: days)
            default: break
            }
        } catch {
            print("Stopped: \(Self.text(error))")
            return 1
        }
        print(Self.usage)
        return 2
    }

    static func days(_ arguments: [String]) -> Int64? {
        if arguments.isEmpty { return 30 }
        guard arguments.count == 2, arguments[0] == "--days", let days = Int64(arguments[1]), (1...30).contains(days) else { return nil }
        return days
    }

    private func status() throws(PilotStoreFailure) -> Int32 {
        let store = try PilotStore.open(rootPath: rootPath, owner: owner)
        switch try store.grant(now: now()).grant {
        case .none: print("No VPN is approved.")
        case .invalid(.expired): print("The approval expired.")
        case .invalid(let refusal): print("The approval in place is not valid (\(refusal)).")
        case .valid(let grant):
            print("Approved until \(Self.date(grant.expiresAt)), for user \(grant.uid):")
            grant.entries.forEach(show)
        }
        let waiting = try store.proposals(uid: uid)
        if !waiting.isEmpty {
            print("Waiting for approval:")
            waiting.forEach { show($0.proposal.subject) }
        }
        return 0
    }

    /// Shows the whole approval that would result, then writes exactly it.
    /// A standing entry for a profile with no new proposal is kept.
    private func approve(days: Int64) throws(PilotStoreFailure) -> Int32 {
        guard interactive else {
            print("Approving needs a terminal, so you can read what you approve. Nothing was changed.")
            return 1
        }
        let store = try PilotStore.open(rootPath: rootPath, owner: owner)
        let reviewed = try store.proposals(uid: uid)
        guard !reviewed.isEmpty else {
            print("Nothing is waiting for approval. Connect the VPN once in the app first.")
            return 1
        }
        var entries = reviewed.map(\.proposal.subject)
        let proposed = Set(entries.map(\.profileID))
        let shown = try store.grant(now: now())
        if case .valid(let standing) = shown.grant, standing.uid == uid {
            entries += standing.entries.filter { !proposed.contains($0.profileID) }
        }
        guard entries.count <= DNSPilotGrant.maximumEntries else {
            print("\(entries.count) VPNs would be approved; at most \(DNSPilotGrant.maximumEntries) are allowed. Nothing was changed.")
            return 1
        }
        for (index, one) in entries.enumerated() {
            for other in entries[(index + 1)...] {
                for name in one.domains {
                    if let clash = other.domains.first(where: { DNSDomainOverlap.overlaps(name, $0) }) {
                        print("Note: two VPNs want competing names (\(name.rawValue), \(clash.rawValue)). Only the first to connect gets its DNS.")
                    }
                }
            }
        }
        print("The app may send lookups for these names to these servers, through each VPN, for \(days) day\(days == 1 ? "" : "s"):")
        entries.forEach(show)
        guard ask("Type yes to approve exactly this: ") == "yes" else {
            print("Not approved. Nothing was changed.")
            return 1
        }
        let issued = now()
        guard let grant = DNSPilotGrant(id: UUID(), uid: uid, issuedAt: issued, expiresAt: issued + days * 24 * 60 * 60, entries: entries) else {
            print("The approval is out of bounds. Nothing was changed.")
            return 1
        }
        try store.commit(grant, reviewed: reviewed, replacing: shown.bytes, now: issued)
        print("Approved until \(Self.date(grant.expiresAt)). Disconnect and reconnect each VPN to use it.")
        return 0
    }

    /// Every value is canonical (its type's parser refuses anything else), so
    /// nothing here can carry a terminal escape.
    private func show(_ subject: DNSPilotSubject) {
        print("  VPN profile \(subject.profileID.rawValue)")
        print("    gateway  \(subject.endpoint.host), port \(subject.endpoint.port)")
        print("    pin      \(subject.serverPin.rawValue)")
        print("    servers  \(subject.servers.map(\.rawValue).joined(separator: ", "))")
        print("    names    \(subject.domains.map(\.rawValue).joined(separator: ", "))")
    }

    static func date(_ seconds: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(.iso8601)
    }

    static func text(_ failure: any Error) -> String {
        switch failure as? PilotStoreFailure {
        case .notArmed?: "this Mac is not set up for the pilot yet; run arm first."
        case .busy?: "the app's helper or another approval is using the approval folder. Try again."
        case .changed(let name)?: "\(name) changed while you were reading it. Nothing was approved; run approve again."
        case let other?: "\(other)"
        case nil: "\(failure)"
        }
    }
}
