import Darwin
import FixtureDNSRecord
import Foundation
import VPNCore

/// The administrator's command, apart from the terminal and the clock: what
/// it prints, asks and writes. Runs as root through `sudo`; approvals are
/// bound to the user who ran `sudo`.
public struct PilotCommand {
    public static let usage = "usage: dns-pilot-admin arm | status | approve [--days 1-30] [--only PROFILE_ID [--beside APPROVED_ID] [--also NAME]...] | remember | "
        + "renew [--days 1-7] PROFILE_ID [PROFILE_ID] | revoke [--keep-earlier]"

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
            case "remember" where arguments.count == 1:
                return try remember()
            case "renew":
                guard let options = Self.renewal(Array(arguments.dropFirst())) else { break }
                return try renew(options.profiles, days: options.days)
            case "revoke" where arguments.count == 1 || arguments.dropFirst() == ["--keep-earlier"]:
                try PilotStore.open(rootPath: rootPath, owner: owner).revoke(keepingEarlier: arguments.count == 2)
                guard try saysWhatTheAppAllows() else { return 1 }
                print("Approval withdrawn. A connected VPN may still be removing its DNS: check in the app that it no longer shows DNS configured or cleanup pending.")
                return 0
            case "approve":
                guard let options = Self.options(Array(arguments.dropFirst())) else { break }
                return try approve(days: options.days, scope: options.scope)
            default: break
            }
        } catch {
            print("Stopped: \(Self.text(error))")
            return 1
        }
        print(Self.usage)
        return 2
    }

    static func renewal(_ arguments: [String]) -> (days: Int64, profiles: [ProfileID])? {
        var days: Int64 = 7, rest = arguments[...]
        if rest.first == "--days" {
            guard rest.count > 1, let count = Int64(rest[rest.startIndex + 1]), (1...7).contains(count) else { return nil }
            days = count; rest = rest.dropFirst(2)
        }
        let profiles = rest.compactMap(ProfileID.init(rawValue:))
        guard (1...DNSPilotGrant.maximumEntries).contains(rest.count), profiles.count == rest.count, Set(profiles).count == profiles.count else { return nil }
        return (days, profiles)
    }

    /// Shows the approval in place and, after a typed yes, keeps it for
    /// `renew`: no VPN has to connect and ask again for that.
    private func remember() throws(PilotStoreFailure) -> Int32 {
        guard interactive else {
            print("This needs a terminal, so you can read what you allow. Nothing was changed.")
            return 1
        }
        let store = try PilotStore.open(rootPath: rootPath, owner: owner)
        let shown = try store.grant(now: now())
        guard case .valid(let grant) = shown.grant, let bytes = shown.bytes, grant.uid == uid else {
            print("No approval of yours is in place. Nothing was changed.")
            return 1
        }
        guard try !refusesForTheApp(grant.entries.map(\.profileID)) else { return 1 }
        print("Approved now. Unattended sessions may approve exactly this again, without asking, for 30 days:")
        grant.entries.forEach(show)
        guard ask("Type yes to allow that: ") == "yes" else {
            print("Not allowed. Nothing was changed.")
            return 1
        }
        guard try !refusesForTheApp(grant.entries.map(\.profileID)) else { return 1 }
        try store.keepStanding(bytes, uid: uid, now: now())
        print("Kept for unattended sessions.")
        return 0
    }

    /// Issues what the user typed yes to before, exactly, without asking.
    private func renew(_ profiles: [ProfileID], days: Int64) throws(PilotStoreFailure) -> Int32 {
        let store = try PilotStore.open(rootPath: rootPath, owner: owner)
        guard try !refusesForTheApp(profiles) else { return 1 }
        let grant = try store.renew(profiles, uid: uid, seconds: days * 24 * 60 * 60, now: now())
        print("Approved as you did before, until \(Self.date(grant.expiresAt)):")
        grant.entries.forEach(show)
        return 0
    }

    static func options(_ arguments: [String]) -> (days: Int64, scope: PilotScope)? {
        var days: Int64?, only: ProfileID?, beside: ProfileID?, also: [DNSDomain] = [], rest = arguments[...]
        while let name = rest.popFirst() {
            guard let value = rest.popFirst() else { return nil }
            switch name {
            case "--days":
                guard days == nil, let count = Int64(value), (1...30).contains(count) else { return nil }
                days = count
            case "--only":
                guard only == nil, let profile = ProfileID(rawValue: value) else { return nil }
                only = profile
            case "--beside":
                guard beside == nil, let profile = ProfileID(rawValue: value) else { return nil }
                beside = profile
            case "--also":
                guard let name = DNSDomain(rawValue: value) else { return nil }
                also.append(name)
            default: return nil
            }
        }
        switch (only, beside) {
        // Added names belong to one named profile.
        case (nil, nil) where also.isEmpty: return (days ?? 30, .any)
        case (let only?, nil): return (days ?? 30, .only(only, also: also))
        case (let only?, let beside?) where only != beside: return (days ?? 30, .only(only, beside: beside, also: also))
        default: return nil
        }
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
            for entry in grant.entries where grant.uid == uid {
                if try PilotStore.appDecision(rootPath: rootPath, owner: owner, uid: uid, profileID: entry.profileID) != .none {
                    print("  Not in use for \(entry.profileID.rawValue): this was decided in the app.")
                }
            }
        }
        let waiting = try store.proposals(uid: uid)
        if !waiting.isEmpty {
            print("Waiting for approval:")
            waiting.forEach { show($0.proposal.subject) }
        }
        for record in try store.earlier(uid: uid, now: now()) {
            print("Can be approved again without asking until \(Self.date(record.expiresAt)): \(record.entries[0].profileID.rawValue)")
        }
        return 0
    }

    /// Shows the whole approval that would result, then writes exactly it.
    /// A standing entry for a profile with no new proposal is kept. Anything
    /// outside `scope` refuses the whole, here and again in `commit`.
    private func approve(days: Int64, scope: PilotScope) throws(PilotStoreFailure) -> Int32 {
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
        if case .only(let only, _, let also) = scope, !also.isEmpty, let index = entries.firstIndex(where: { $0.profileID == only }) {
            guard let extended = entries[index].adding(also) else {
                print("An added name is repeated, already asked for by the VPN, or cannot be used. Nothing was changed.")
                return 1
            }
            entries[index] = extended
        }
        let proposed = Set(entries.map(\.profileID))
        let shown = try store.grant(now: now())
        if case .valid(let standing) = shown.grant, standing.uid == uid {
            entries += standing.entries.filter { !proposed.contains($0.profileID) }
        }
        // Also what would only be kept: the whole approval is written anew.
        guard try !refusesForTheApp(entries.map(\.profileID)) else { return 1 }
        switch scope.refusal(entries: entries, waiting: reviewed.map(\.proposal.subject), standing: shown.grant, uid: uid) {
        case .otherUser?:
            print("Another user's approval is in place. Nothing was changed.")
            return 1
        case .competingNames?:
            print("The two VPNs want competing names. Nothing was changed.")
            return 1
        case .some:
            print("The VPNs waiting and approved are not exactly the ones asked for. Nothing was changed.")
            return 1
        case nil: break
        }
        guard entries.count <= DNSPilotGrant.maximumEntries else {
            print("\(entries.count) VPNs would be approved; at most \(DNSPilotGrant.maximumEntries) are allowed. Nothing was changed.")
            return 1
        }
        for (index, one) in entries.enumerated() {
            for other in entries[(index + 1)...] {
                for name in one.allDomains {
                    if let clash = other.allDomains.first(where: { DNSDomainOverlap.overlaps(name, $0) }) {
                        print("Note: two VPNs want competing names (\(name.rawValue), \(clash.rawValue)). "
                            + (name == clash ? "Only the first to connect gets this name." : "Only the first to connect gets its DNS."))
                    }
                }
            }
        }
        print("The app may send lookups for these names to these servers, through each VPN, for \(days) day\(days == 1 ? "" : "s"):")
        entries.forEach(show)
        print("Unattended sessions may approve exactly this again, without asking, for 30 days.")
        guard ask("Type yes to approve exactly this: ") == "yes" else {
            print("Not approved. Nothing was changed.")
            return 1
        }
        guard try !refusesForTheApp(entries.map(\.profileID)) else { return 1 }
        let issued = now()
        guard let grant = DNSPilotGrant(id: UUID(), uid: uid, issuedAt: issued, expiresAt: issued + days * 24 * 60 * 60, entries: entries) else {
            print("The approval is out of bounds. Nothing was changed.")
            return 1
        }
        try store.commit(grant, reviewed: reviewed, replacing: shown.bytes, scope: scope, remembering: true, now: issued)
        print("Approved until \(Self.date(grant.expiresAt)). Disconnect and reconnect each VPN to use it.")
        return 0
    }

    /// A decision in the app stands above this approval, also one to take the
    /// names back. An approval that would have no effect is not given.
    private func refusesForTheApp(_ profiles: [ProfileID]) throws(PilotStoreFailure) -> Bool {
        var refused = false
        for profile in profiles {
            guard try PilotStore.appDecision(rootPath: rootPath, owner: owner, uid: uid, profileID: profile) != .none else { continue }
            print("Decided in the app for VPN profile \(profile.rawValue): only the app can approve its names now. Nothing was changed.")
            refused = true
        }
        return refused
    }

    /// True when nothing that the app allowed goes on after a withdrawal.
    private func saysWhatTheAppAllows() throws(PilotStoreFailure) -> Bool {
        var isAll = true
        for (profile, decision) in try PilotStore.appDecisions(rootPath: rootPath, owner: owner, uid: uid) {
            switch decision {
            case .none, .takenBack: continue
            case .approved: print("Withdrawn here, but still approved in the app for VPN profile \(profile.rawValue). Take it back there.")
            case .unreadable: print("Withdrawn here. The decision in the app for VPN profile \(profile.rawValue) cannot be read; no name counts under it.")
            }
            isAll = false
        }
        return isAll
    }

    /// Every value is canonical (its type's parser refuses anything else), so
    /// nothing here can carry a terminal escape.
    private func show(_ subject: DNSPilotSubject) {
        print("  VPN profile \(subject.profileID.rawValue)")
        print("    gateway  \(subject.endpoint.host), port \(subject.endpoint.port)")
        print("    pin      \(subject.serverCheck.rawValue)")
        print("    servers  \(subject.servers.map(\.rawValue).joined(separator: ", "))")
        if !subject.domains.isEmpty { print("    names    \(subject.domains.map(\.rawValue).joined(separator: ", "))") }
        if !subject.profileDomains.isEmpty { print("    yours    \(subject.profileDomains.map(\.rawValue).joined(separator: ", "))   (entered in the profile)") }
        if !subject.extraDomains.isEmpty { print("    added    \(subject.extraDomains.map(\.rawValue).joined(separator: ", "))") }
    }

    static func date(_ seconds: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(.iso8601)
    }

    static func text(_ failure: any Error) -> String {
        switch failure as? PilotStoreFailure {
        case .notArmed?: "this Mac is not set up for the pilot yet; run arm first."
        case .otherProfile?: "the VPNs waiting or approved are no longer exactly the ones asked for. Nothing was approved."
        case .competingNames?: "the two VPNs want competing names. Nothing was approved."
        case .otherUser?: "another user's approval is in place. Nothing was approved."
        case .busy?: "the app's helper or another approval is using the approval folder. Try again."
        case .changed(let name)?: "\(name) changed while you were reading it. Nothing was approved; run approve again."
        case .notRemembered(let profile)?: "there is no earlier approval of \(profile.rawValue) to reuse. Nothing was approved; approve it yourself."
        case .differs(let profile)?: "\(profile.rawValue) has something else in place, or now asks for something else, than you approved for reuse. Nothing was approved; see status, then approve it yourself."
        case let other?: "\(other)"
        case nil: "\(failure)"
        }
    }
}
