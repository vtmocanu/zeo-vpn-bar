import VPNCore
import VPNRuntime

/// The unused search names of a connected gateway in the editor, each with a
/// tick (PRD #4). A ticked name is one of the user's own names in the draft
/// and nothing else. What the gateway sent is not stored.
struct OfferedNamesDisplay: Equatable, Sendable {
    static let title = "Also sent by the gateway, not used"
    static let meaning = "Tick only names that belong to the organization that runs this VPN. "
        + "If something under a name stops working, take the name out again and reconnect."
    static let counts = "After you save, the next connection asks for the ticked names. If your approval does not have them yet, approve them then on this VPN's page."
    static let sharedEnding = "Many organizations can share this ending. Tick it only if all of it belongs to this VPN."
    static let notAdded = "Zeo cannot add this name."

    /// What the app knows about another profile.
    struct OtherVPN: Equatable, Sendable {
        let name: String
        /// The user's names, and the gateway's while it is connected.
        let names: [DNSDomain]
        /// Without addresses: those need no lookup.
        let gatewayHosts: [String]
    }

    struct Row: Equatable, Sendable, Identifiable {
        let name: DNSDomain
        let isChosen: Bool
        /// Why it cannot be ticked; nil for a ticked one, which can always go.
        let note: String?
        let warnings: [String]
        var canChange: Bool { isChosen || note == nil }
        var id: String { name.rawValue }
    }

    let rows: [Row]
    let isCut: Bool
    /// The names that "Select All" ticks, in the gateway's order.
    let selectable: [DNSDomain]

    /// Nil when the gateway sent none. Everything here is about the next
    /// connection: `own` and `usesGatewayNames` are what the draft has.
    init?(_ metadata: EngineNetworkMetadata, own: Set<DNSDomain>, usesGatewayNames: Bool, others: [OtherVPN]) {
        guard !metadata.unusedSearchDomains.isEmpty else { return nil }
        let sent = usesGatewayNames ? (metadata.splitDNSDomains + [metadata.defaultDomain].compactMap(\.self)).filter(NetworkPolicy.canAnswer) : []
        let mine = own.sorted { $0.rawValue < $1.rawValue }
        let room = NetworkPolicy.maximumExtraDomains - own.count
        rows = metadata.unusedSearchDomains.map { name in
            let isChosen = own.contains(name)
            let note: String? = if isChosen {
                nil
            } else if !Self.canAdd(name) {
                Self.notAdded
            } else if let over = sent.first(where: { Self.covers($0, name) }) {
                "Below " + UnusedNamesDisplay.text(over) + ", which the gateway sent as a name to use."
            } else if let over = mine.first(where: { Self.covers($0, name) }) {
                "Below " + UnusedNamesDisplay.text(over) + ", which you added."
            } else if room <= 0 {
                "This VPN already has \(NetworkPolicy.maximumExtraDomains) names that you added, the most it can have."
            } else {
                nil
            }
            return Row(name: name, isChosen: isChosen, note: note, warnings: note == nil ? Self.warnings(name, others) : [])
        }
        isCut = metadata.moreUnusedSearchDomains
        let free = rows.filter { !$0.isChosen && $0.note == nil && $0.warnings.isEmpty }.map(\.name)
        // A name below another one of these needs no place of its own.
        let widest = free.filter { name in !free.contains { $0 != name && Self.covers($0, name) } }
        selectable = Array(widest.prefix(max(0, room)))
    }

    /// The same names that the user could type.
    static func canAdd(_ name: DNSDomain) -> Bool { NetworkPolicy.canAnswer(name) && DNSDomain.typed(name.rawValue) == name }

    private static func warnings(_ name: DNSDomain, _ others: [OtherVPN]) -> [String] {
        var warnings = isSharedEnding(name) ? [sharedEnding] : []
        for other in others {
            if let theirs = other.names.first(where: { covers($0, name) || covers(name, $0) }) {
                warnings.append((theirs == name ? "\(other.name) has this name too."
                        : "\(other.name) has " + UnusedNamesDisplay.text(theirs) + ", which is \(covers(theirs, name) ? "above" : "below") this name.")
                    + " While both are connected, the VPN that connected later might not use all of its names.")
            }
            if other.gatewayHosts.contains(where: { covers(name.rawValue, $0) }) {
                warnings.append("The server of \(other.name) is under this name. Its address could then be looked up through this VPN.")
            }
        }
        return warnings
    }

    /// Endings such as `co.uk`: a usual word below a country. Only a hint for
    /// the user. The app has no list of all such endings.
    static func isSharedEnding(_ name: DNSDomain) -> Bool {
        let labels = name.rawValue.split(separator: ".")
        return labels.count == 2 && labels[1].count == 2
            && ["ac", "co", "com", "edu", "gob", "gouv", "gov", "ne", "net", "or", "org"].contains(labels[0])
    }

    private static func covers(_ wide: DNSDomain, _ name: DNSDomain) -> Bool { covers(wide.rawValue, name.rawValue) }
    private static func covers(_ wide: String, _ name: String) -> Bool { name == wide || name.hasSuffix("." + wide) }
}

extension ProfileEditor {
    /// Only while this VPN is connected. Nil for a build that cannot add names.
    var offeredNames: OfferedNamesDisplay? {
        guard LeftOutRoutesDisplay.isAvailable, case .edit(let id) = mode, let metadata = model.connectedDetails(of: id)?.metadata else { return nil }
        return OfferedNamesDisplay(metadata, own: draft.addedNames, usesGatewayNames: draft.usesGatewayNames, others: model.otherVPNs(than: id))
    }

    /// The user's names without the ones that the gateway's list shows.
    func namesBesideOffered(_ offered: OfferedNamesDisplay?) -> [DNSDomain] {
        let shown = Set(offered?.rows.map(\.name) ?? [])
        return addedNames.filter { !shown.contains($0) }
    }

    func setOffered(_ isChosen: Bool, _ name: DNSDomain) {
        guard isChosen else { return removeAddedName(name) }
        guard offeredNames?.rows.contains(where: { $0.name == name && $0.canChange }) == true else { return }
        addOffered([name])
    }

    func selectAllOffered() { addOffered(offeredNames?.selectable ?? []) }
}

extension AppModel {
    fileprivate func connectedDetails(of id: ProfileID) -> RuntimeConnectionDetails? {
        guard let state = runtimeStates[id], state.isConnected else { return nil }
        return ProfileStatusDisplay.current(connectionDetails[id], for: state)
    }

    fileprivate func otherVPNs(than id: ProfileID) -> [OfferedNamesDisplay.OtherVPN] {
        profiles.filter { $0.id != id }.map { other in
            let policy = other.networkPolicyExtension
            // What it has now and what its next connection asks for: a change
            // that was saved does not touch the present connection.
            let live = connectedDetails(of: other.id), report = live?.network
            let usesGatewayNames = policy?.usesGatewayNames != false || report?.usesGatewayNames != false
            let sent = usesGatewayNames ? live?.metadata.map { $0.splitDNSDomains + [$0.defaultDomain].compactMap(\.self) } ?? [] : []
            return .init(name: DisplayText.sanitize(other.displayName),
                         names: sent + (report?.addedDomains ?? []) + (policy?.extraDomains ?? []),
                         gatewayHosts: other.endpoints.map(\.host).filter { IPAddressLiteral(rawValue: $0) == nil })
        }
    }
}
