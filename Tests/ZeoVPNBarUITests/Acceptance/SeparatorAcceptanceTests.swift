import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D11.2 (U+2028/U+2029 in names and slot labels) and A3 R1b-5 (a store
/// holding one now loads into recovery).
@Suite("Acceptance: line and paragraph separators", .timeLimit(.minutes(1)))
@MainActor
struct SeparatorAcceptanceTests {
    static let separators: [Character] = ["\u{2028}", "\u{2029}"]

    static func placements(_ separator: Character) -> [String] {
        let s = String(separator)
        return ["Profile\(s)A", "\(s)Profile A", "Profile A\(s)", "Pro\(s)\(s)file", "A \(s) B", s]
    }

    private func hasSeparator(_ text: String) -> Bool {
        text.unicodeScalars.contains { $0.value == 0x2028 || $0.value == 0x2029 }
    }

    @Test("no accepted profile name contains a separator, wherever it is typed; an interior one is refused")
    func displayNames() throws {
        let valid = try AccFixtures.profile()
        for separator in Self.separators {
            for name in Self.placements(separator) {
                let created = try? VPNProfile(displayName: name, backend: .openConnect, endpoints: valid.endpoints)
                #expect(created.map { !hasSeparator($0.displayName) } ?? true, "\(name.unicodeScalars.map(\.value))")
                let renamed = try? valid.renamed(to: name)
                #expect(renamed.map { !hasSeparator($0.displayName) } ?? true)
            }
            #expect(throws: VPNProfileValidationError.invalidDisplayName) {
                try VPNProfile(displayName: "Profile\(separator)A", backend: .openConnect, endpoints: valid.endpoints)
            }
            #expect(throws: VPNProfileValidationError.invalidDisplayName) { try valid.renamed(to: "Profile\(separator)A") }
        }
        // Control: the same shapes with an ordinary space are accepted.
        #expect(try VPNProfile(displayName: "Profile A", backend: .openConnect, endpoints: valid.endpoints).displayName == "Profile A")
    }

    @Test("no slot label containing a separator can be declared, wherever it appears")
    func slotLabels() throws {
        let slot = CredentialSlotID(rawValue: "login-password")!
        for separator in Self.separators {
            for label in Self.placements(separator) {
                #expect(throws: CredentialContractError.invalidLabel) {
                    try CredentialSlotDescriptor(id: slot, kind: .password, persistencePolicy: .allowed, label: label)
                }
            }
        }
        #expect(try CredentialSlotDescriptor(id: slot, kind: .password, persistencePolicy: .allowed, label: "Pass word").label == "Pass word")
    }

    /// Writes a store holding "Profile QQ", then rewrites the name bytes in the
    /// primary (and optionally the backup) with `replacement`.
    private func storeWithEditedName(_ replacement: String, editBackup: Bool) async throws -> ProfileStorePaths {
        let paths = AccFixtures.temporaryPaths()
        try await AccFixtures.seed(paths, profiles: [try AccFixtures.profile("Profile QQ")])
        var targets = ["profiles.json"]
        if editBackup { targets.append("profiles.backup.json") }
        for name in targets {
            let url = AccFixtures.storeDirectory(paths).appendingPathComponent(name)
            let text = try String(contentsOf: url, encoding: .utf8)
            #expect(text.contains("Profile QQ"))
            try Data(text.replacingOccurrences(of: "Profile QQ", with: replacement).utf8).write(to: url)
        }
        return paths
    }

    @Test("a stored name with a separator (raw or escaped) puts the store into recovery; restore is offered only when the backup is clean", arguments: ["Profile Q\u{2028}Q", "Profile Q\\u2029Q"])
    func storedSeparatorEntersRecovery(replacement: String) async throws {
        for editBackup in [false, true] {
            let paths = try await storeWithEditedName(replacement, editBackup: editBackup)
            let helper = AccHelper()
            let rig = AccRig.make(paths: paths, helper: helper)
            await rig.model.start()
            guard case .recovery(let report) = await rig.model.profileStore.state else {
                Issue.record("store loaded ready with a separator in a name (backup edited: \(editBackup))")
                continue
            }
            #expect(report.reason == .validationFailed(.invalidDisplayName))
            #expect(report.backupAvailable == !editBackup)
            await #expect(throws: ProfileStoreError.recoveryRequired) { try await rig.model.profileStore.profiles() }
            if !editBackup {
                try await rig.model.profileStore.restoreFromValidatedBackup(clearing: CheckStore(paths: paths))
                #expect(try await rig.model.profileStore.profiles().map(\.displayName) == ["Profile QQ"])
            } else {
                await #expect(throws: ProfileStoreError.backupUnavailable) {
                    try await rig.model.profileStore.restoreFromValidatedBackup(clearing: CheckStore(paths: paths))
                }
            }
            #expect(helper.calls.isEmpty)
        }
    }

    /// Positive control for the file edit: the same rewrite with ordinary
    /// characters still loads ready, so the recovery above is the separator's.
    @Test("control: the same rewrite with ordinary characters loads ready")
    func controlOrdinaryEditLoads() async throws {
        let paths = try await storeWithEditedName("Profile QR", editBackup: true)
        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        #expect(await rig.model.profileStore.state == .ready)
        #expect(try await rig.model.profileStore.profiles().map(\.displayName) == ["Profile QR"])
    }
}
