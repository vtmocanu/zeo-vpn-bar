import Foundation
import Testing
import VPNCore
@testable import ProfileStore

// Neutral example identities and hosts only — no real hosts, orgs, or secrets.
enum Fixtures {
    static let idA = "11111111-1111-4111-8111-111111111111"
    static let idB = "22222222-2222-4222-8222-222222222222"
    static let idC = "33333333-3333-4333-8333-333333333333"
    static let operationID = "44444444-4444-4444-8444-444444444444"

    static func makeBase() -> URL {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("profilestore-tests-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        return base
    }

    static func profile(
        id: String = idA,
        name: String = "Work VPN",
        backend: VPNBackend = .openConnect,
        endpoints: [(String, Int)] = [("vpn.example.com", 443)]
    ) throws -> VPNProfile {
        try VPNProfile(
            id: #require(ProfileID(rawValue: id)),
            displayName: name,
            backend: backend,
            endpoints: endpoints.map { try VPNEndpoint(host: $0.0, port: $0.1) }
        )
    }

    static func catalog(_ profiles: VPNProfile...) throws -> ProfileCatalog {
        var catalog = ProfileCatalog()
        for profile in profiles { try catalog.insertUnique(profile) }
        return catalog
    }
}

/// Direct on-disk access that bypasses ``ProfileStore``, so tests can plant
/// crafted or corrupt files and assert byte-identical preservation.
struct StoreFiles {
    let paths: ProfileStorePaths

    init(base: URL) {
        paths = ProfileStorePaths(baseDirectory: base)
    }

    func writeProfiles(_ contents: Data) throws {
        try FileManager.default.createDirectory(at: paths.storeDirectory, withIntermediateDirectories: true)
        try contents.write(to: paths.profilesFile)
    }

    func writeProfiles(_ json: String) throws {
        try writeProfiles(Data(json.utf8))
    }

    func writeBackup(_ contents: Data) throws {
        try FileManager.default.createDirectory(at: paths.storeDirectory, withIntermediateDirectories: true)
        try contents.write(to: paths.profilesBackupFile)
    }

    func writeManifest(_ contents: Data) throws {
        try FileManager.default.createDirectory(at: paths.storeDirectory, withIntermediateDirectories: true)
        try contents.write(to: paths.manifestFile)
    }

    func readProfiles() throws -> Data {
        try Data(contentsOf: paths.profilesFile)
    }

    func readBackup() throws -> Data {
        try Data(contentsOf: paths.profilesBackupFile)
    }

    func profilesPermissions() -> Int? {
        try? FileManager.default.attributesOfItem(atPath: paths.profilesFile.path)[.posixPermissions] as? Int
    }

    func directoryPermissions() -> Int? {
        try? FileManager.default.attributesOfItem(atPath: paths.storeDirectory.path)[.posixPermissions] as? Int
    }
}

func recoveryReason(_ state: LoadState) -> RecoveryReport.Reason? {
    if case .recovery(let report) = state { return report.reason }
    return nil
}

// MARK: JSON fixture builders

func profileObjectJSON(
    id: String,
    displayName: String = "Work VPN",
    backend: String = "openConnect",
    endpoints: String = #"[{"host":"vpn.example.com","port":443}]"#,
    backendExtension: String = "null",
    networkPolicyExtension: String = "null"
) -> String {
    """
    {"backend":"\(backend)","backendExtension":\(backendExtension),\
    "displayName":"\(displayName)","endpoints":\(endpoints),\
    "id":"\(id)","networkPolicyExtension":\(networkPolicyExtension)}
    """
}

func rootJSON(schemaVersion: String = "1", profiles: [String]) -> String {
    "{\"profiles\":[\(profiles.joined(separator: ","))],\"schemaVersion\":\(schemaVersion)}"
}

/// A synthetic v0→v1 migrator used only to prove the migration seam runs and
/// re-validates its output. It rewrites the version token in place.
struct SchemaZeroToOneMigrator: ProfileMigrator {
    let sourceVersion = 0

    func migrate(_ data: Data) throws -> Data {
        guard let text = String(data: data, encoding: .utf8) else { return data }
        return Data(text.replacingOccurrences(of: "\"schemaVersion\":0", with: "\"schemaVersion\":1").utf8)
    }
}
