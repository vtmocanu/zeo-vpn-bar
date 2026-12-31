import Foundation
import OpenVPNImport
import ProfileStore
import VPNCore
import VPNRuntime

extension AppModel {
    /// False in a build without the engine: then nothing offers an import.
    var importsOpenVPN: Bool { dependencies.openVPN != nil }

    func reloadOpenVPN() async {
        guard let openVPN = dependencies.openVPN else { return }
        await openVPN.announce()
        var found: [ProfileID: OpenVPNProfiles.Status] = [:]
        for profile in profiles where profile.backend == .openVPN {
            found[profile.id] = try? await openVPN.status(of: profile.id)
        }
        openVPNStates = found
    }

    func removeOpenVPNLeftovers() async { try? await dependencies.openVPN?.removeLeftovers() }

    func useImportedServers(_ id: ProfileID) async {
        guard let openVPN = dependencies.openVPN, profileEditingBlock == nil else { return }
        do {
            try await openVPN.useImportedServers(id)
            profileMessages[id] = nil
        } catch let error as ProfileStoreError {
            profileMessages[id] = .profileStore(error)
        } catch {
            profileMessages[id] = .unexpected
        }
        await reloadLists()
    }
}

/// The page's part about an imported profile.
struct OpenVPNProfileDisplay: Equatable, Sendable {
    let servers: [String]
    /// The certificate's expiry, or nil without one.
    let certificate: String?
    let certificateWarns: Bool
    let oldSettings: String?
    /// What stops the profile from being used.
    let problem: String?
    let offersImportedServers: Bool

    init(_ status: OpenVPNProfiles.Status, now: Date, calendar: Calendar) {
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
        if let text = record?.settings.clientCertificate {
            let details = OpenVPNFile.certificateDetails(text)
            let expiry = ClientIdentityExpiry(
                ClientIdentityDetails(name: details?.name, expires: details?.expires), now: now, calendar: calendar)
            certificate = "Client certificate: " + (expiry.text(in: calendar.timeZone) ?? CertificateCardDisplay.noExpiry)
            certificateWarns = expiry.warns
        } else {
            (certificate, certificateWarns) = (nil, false)
        }
    }
}
