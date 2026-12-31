import Foundation
import VPNCore

/// Resolves the on-disk locations ProfileStore owns, from an injectable base.
///
/// Tests pass a temporary base so they never touch the real Application Support
/// directory. The production base is a compiled-in derivation, never sourced
/// from the environment or process arguments.
public struct ProfileStorePaths: Sendable {
    /// The directory that contains the store's owned subdirectory.
    public let baseDirectory: URL

    public init(baseDirectory: URL) {
        self.baseDirectory = baseDirectory
    }

    /// The production base under the user's Application Support directory.
    public static let production = ProfileStorePaths(baseDirectory: productionBase)

    private static var productionBase: URL {
        let applicationSupport = FileManager.default
            .urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first
            ?? FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support", isDirectory: true)
        return applicationSupport.appendingPathComponent(
            "io.github.vtmocanu.zeo-vpn-bar",
            isDirectory: true
        )
    }

    /// The owner-only directory (0700) holding every store artifact.
    var storeDirectory: URL {
        baseDirectory.appendingPathComponent("ProfileStore", isDirectory: true)
    }

    var profilesFile: URL {
        storeDirectory.appendingPathComponent("profiles.json")
    }

    var profilesBackupFile: URL {
        storeDirectory.appendingPathComponent("profiles.backup.json")
    }

    var manifestFile: URL {
        storeDirectory.appendingPathComponent("cleanup-manifest.json")
    }

    var manifestBackupFile: URL {
        storeDirectory.appendingPathComponent("cleanup-manifest.backup.json")
    }

    var localPreferencesFile: URL {
        storeDirectory.appendingPathComponent("local-preferences.json")
    }

    /// The owner-only directory (0700) of imported client identities: one
    /// 0600 file per identity, named by its ID.
    var identitiesDirectory: URL {
        storeDirectory.appendingPathComponent("identities", isDirectory: true)
    }

    /// The app-owned encrypted identity copy used by an auth runner. Reading
    /// its contents still goes through ProfileStore's bounded, no-follow API.
    public func identityFile(_ id: ClientIdentityID) -> URL {
        identitiesDirectory.appendingPathComponent(id.rawValue, isDirectory: false)
    }

    /// The owner-only directory (0700) of the settings of imported OpenVPN
    /// profiles: one 0600 file per profile, named by its ID.
    var openVPNDirectory: URL {
        storeDirectory.appendingPathComponent("openvpn", isDirectory: true)
    }

    /// Empty; only locked. See ``OpenVPNPresence``.
    var openVPNLockFile: URL {
        storeDirectory.appendingPathComponent("openvpn.lock", isDirectory: false)
    }

    var openVPNImportLockFile: URL {
        storeDirectory.appendingPathComponent("openvpn-import.lock", isDirectory: false)
    }

    func openVPNFile(_ profile: ProfileID) -> URL {
        openVPNDirectory.appendingPathComponent(profile.rawValue, isDirectory: false)
    }

    /// A timestamped quarantine location for a corrupt original preserved by a
    /// restore (never overwritten, never moved).
    func quarantineURL(timestamp: String) -> URL {
        storeDirectory.appendingPathComponent("profiles.corrupt-\(timestamp).json")
    }

    /// A timestamped location for an unreadable local preferences file kept
    /// before it is replaced.
    func localPreferencesQuarantineURL(timestamp: String) -> URL {
        storeDirectory.appendingPathComponent("local-preferences.corrupt-\(timestamp).json")
    }

    /// A timestamped quarantine location for a corrupt cleanup manifest
    /// preserved by a manifest restore.
    func manifestQuarantineURL(timestamp: String) -> URL {
        storeDirectory.appendingPathComponent("cleanup-manifest.corrupt-\(timestamp).json")
    }
}
