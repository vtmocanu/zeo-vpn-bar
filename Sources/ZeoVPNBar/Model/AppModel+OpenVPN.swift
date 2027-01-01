import Foundation
import OpenVPNChannel
import OpenVPNImport
import ProfileStore
import VPNCore
import VPNRuntime

extension AppModel {
    /// False in a build without the engine: then nothing offers an import.
    var importsOpenVPN: Bool { dependencies.openVPN != nil }

    func reloadOpenVPN() async {
        guard let openVPN = dependencies.openVPN else { return }
        var found: [ProfileID: OpenVPNProfiles.Status] = [:]
        for profile in profiles where profile.backend == .openVPN {
            found[profile.id] = try? await openVPN.status(of: profile.id)
        }
        openVPNStates = found
        // In one step, so that no view shows an import without its details.
        certificateDetails.merge(openVPNCertificateDetails) { $1 }
    }

    func removeOpenVPNLeftovers() async { try? await dependencies.openVPN?.removeLeftovers() }

    /// What the user must know about a connection that is up, without opening
    /// its details.
    func openVPNNotices(for profile: VPNProfile) -> [StatusCardDisplay.Notice] {
        guard profile.backend == .openVPN else { return [] }
        return Self.openVPNNotices(state: runtimeStates[profile.id] ?? .disconnected, details: connectionDetails[profile.id])
    }

    static func openVPNNotices(state: ProfileRuntimeState, details: RuntimeConnectionDetails?) -> [StatusCardDisplay.Notice] {
        switch state {
        case .connected, .connectedWithPersistenceWarning: break
        default: return []
        }
        guard let details = ProfileStatusDisplay.current(details, for: state) else { return [] }
        let notes = details.diagnostics.compactMap { OpenVPNNote(rawValue: $0.rawValue) }
        var notices: [StatusCardDisplay.Notice] = []
        let offered = details.metadata.flatMap(offeredTraffic)
        if offered != nil || notes.contains(.wideRoute) {
            notices.append(.init(
                kind: .warning,
                text: (offered.map { "This server wants to carry \($0). Zeo does not do that yet." }
                    ?? "This server sends a very wide route. Zeo does not use it yet.")
                    + (notes.contains(.noOtherRoute) ? " Besides the VPN's own network, it sends no route that Zeo can use." : "")))
        }
        // Not which way the traffic goes: that depends on the kind of route.
        if notes.contains(.unreadableRoute) {
            notices.append(.init(kind: .warning, text: "A route of the server could not be read."))
        }
        if notes.contains(.blockingLeftOut) {
            notices.append(.init(
                kind: .warning, text: "This server asks to block IPv4, IPv6 or DNS outside the VPN. Zeo does not do that."))
        }
        return notices
    }

    /// "All your traffic" when every family that the tunnel has is offered.
    /// Otherwise the one that is. Nil without an offer.
    private static func offeredTraffic(_ metadata: EngineNetworkMetadata) -> String? {
        switch (metadata.allTrafficIPv4.isOffered, metadata.allTrafficIPv6.isOffered) {
        case (false, false): nil
        case (true, false) where metadata.ipv6 != nil: "all your IPv4 traffic"
        case (false, true) where metadata.ipv4 != nil: "all your IPv6 traffic"
        default: "all your traffic"
        }
    }

    func openVPNRecord(_ id: ProfileID) -> OpenVPNRecord? {
        switch openVPNStates[id] {
        case .complete(let record)?, .serversDiffer(let record)?: record
        case .incomplete?, nil: nil
        }
    }

    /// What the profile's page and its editor show of the import. Nil in a
    /// build without the engine.
    func openVPNDisplay(_ id: ProfileID) -> OpenVPNProfileDisplay? {
        openVPNStates[id].map {
            OpenVPNProfileDisplay(
                $0, details: openVPNRecord(id)?.clientCertificateID.flatMap { certificateDetails[$0] },
                now: certificateNow, calendar: certificateCalendar())
        }
    }

    /// What the certificates of the imports say about themselves.
    var openVPNCertificateDetails: [ClientIdentityID: ClientIdentityDetails] {
        var details: [ClientIdentityID: ClientIdentityDetails] = [:]
        for id in openVPNStates.keys {
            guard let record = openVPNRecord(id), let certificate = record.clientCertificateID,
                  let text = record.settings.clientCertificate, let found = OpenVPNFile.certificateDetails(text) else { continue }
            details[certificate] = ClientIdentityDetails(name: found.name, expires: found.expires)
        }
        return details
    }

    func openVPNUsername(_ id: ProfileID) -> String? { openVPNRecord(id)?.settings.username?.rawValue }

    func setOpenVPNUsername(_ text: String, for id: ProfileID) async {
        guard let username = VPNUsername(rawValue: text) else { return }
        await changeOpenVPN(id) { try await $0.setUsername(username, for: id) }
    }

    func useImportedServers(_ id: ProfileID) async {
        await changeOpenVPN(id) { try await $0.useImportedServers(id) }
    }

    private func changeOpenVPN(_ id: ProfileID, _ change: (OpenVPNProfiles) async throws -> Void) async {
        guard let openVPN = dependencies.openVPN, profileEditingBlock == nil else { return }
        do {
            try await change(openVPN)
            profileMessages[id] = nil
        } catch let error as ProfileStoreError {
            profileMessages[id] = .profileStore(error)
        } catch {
            profileMessages[id] = .unexpected
        }
        await reloadLists()
    }
}

/// What the page and the editor say about an imported profile.
struct OpenVPNProfileDisplay: Equatable, Sendable {
    let servers: [String]
    /// Whether the server of this profile asks for a user name.
    let asksForUsername: Bool
    let username: String?
    /// Nil without a certificate.
    let certificate: CertificateCardDisplay?
    let oldSettings: String?
    /// What stops the profile from being used.
    let problem: String?
    let offersImportedServers: Bool

    init(_ status: OpenVPNProfiles.Status, details: ClientIdentityDetails?, now: Date, calendar: Calendar) {
        let record: OpenVPNRecord?
        switch status {
        case .complete(let found): (record, problem, offersImportedServers) = (found, nil, false)
        case .serversDiffer(let found):
            record = found
            problem = "The servers of this profile are not the ones of the imported file. Use the imported servers, or import a new file."
            offersImportedServers = true
        case .incomplete(let reason):
            record = nil
            problem = switch reason {
            case .settingsMissing: "The settings of this profile are missing. Import a new file."
            case .settingsUnreadable: "The settings of this profile are damaged. Import a new file."
            case .newerVersion: "A newer Zeo saved this profile. Update Zeo, or import a new file."
            case .keyMissing: "The key of this profile is not in the Keychain, or it belongs to other settings. Import a new file."
            }
            offersImportedServers = false
        }
        servers = record.map { OpenVPNImportDisplay.servers($0.settings) } ?? []
        oldSettings = record.flatMap { OpenVPNImportDisplay.oldSettings($0.settings) }
        asksForUsername = record?.settings.asksForPassword == true
        username = record?.settings.username?.rawValue
        certificate = record?.settings.clientCertificate.map { _ in
            CertificateCardDisplay(
                status: .saved, details: details.map { .known($0) } ?? .missing, now: now, calendar: calendar)
        }
    }
}
