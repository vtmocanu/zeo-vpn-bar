import Foundation

/// The runner programs. The list is fixed: no caller names a program or a path.
public enum RunnerKind: CaseIterable, Sendable {
    case openConnect
    case openVPN

    /// The signing identifier, which is also the name of the executable.
    public var identifier: String {
        switch self {
        case .openConnect: "io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
        case .openVPN: "io.github.vtmocanu.zeo-vpn-bar.openvpn-runner"
        }
    }
}

public enum RunnerArchitecture: String, CaseIterable, Sendable {
    case arm64
    case x86_64
}

/// One architecture slice's code-directory hash: exactly 40 lowercase hex
/// characters (20 bytes).
public struct RunnerCodeDirectoryHash: Hashable, Sendable {
    public let hex: String

    public init?(hex: String) {
        let bytes = Array(hex.utf8)
        guard bytes.count == 40,
              bytes.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
        else {
            return nil
        }
        self.hex = hex
    }
}

public enum RunnerCodeIdentityError: Error, Equatable, Sendable {
    case missingArchitecture
    case invalidTeamID
}

/// The identity the runner must present: its signing team (nil for an
/// unsigned development build) and the code-directory hash of each
/// architecture slice.
public struct RunnerCodeIdentity: Equatable, Sendable {
    /// The OpenConnect runner's.
    public static let runnerIdentifier = RunnerKind.openConnect.identifier

    public let kind: RunnerKind

    /// Nil, or exactly 10 characters of A-Z and 0-9.
    public let teamID: String?
    /// Both architectures are required.
    public let codeDirectoryHashes: [RunnerArchitecture: RunnerCodeDirectoryHash]

    public init(
        kind: RunnerKind = .openConnect, teamID: String?, codeDirectoryHashes: [RunnerArchitecture: RunnerCodeDirectoryHash]
    ) throws {
        if let teamID {
            let bytes = Array(teamID.utf8)
            guard bytes.count == 10,
                  bytes.allSatisfy({ (0x41...0x5A).contains($0) || (0x30...0x39).contains($0) })
            else {
                throw RunnerCodeIdentityError.invalidTeamID
            }
        }
        guard RunnerArchitecture.allCases.allSatisfy({ codeDirectoryHashes[$0] != nil }) else {
            throw RunnerCodeIdentityError.missingArchitecture
        }
        self.kind = kind
        self.teamID = teamID
        self.codeDirectoryHashes = codeDirectoryHashes
    }
}

/// The process-wide, write-once runner identities, one for each kind. Each executable's `main`
/// installs its build's generated identity before anything verifies a runner.
public enum RunnerIdentityRegistry {
    private final class Storage: @unchecked Sendable {
        let lock = NSLock()
        var identities: [RunnerKind: RunnerCodeIdentity] = [:]
        /// Written on every install and never read: the store keeps the ad
        /// hoc build marker linked wherever `install` is.
        var adHocBuildMarker: StaticString?
    }

    private static let storage = Storage()

    /// The first call for a kind wins. A later call with the same value does nothing; a
    /// later call with a different value is a programming error and traps.
    public static func install(_ identity: RunnerCodeIdentity) {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        storage.adHocBuildMarker = RunnerVerifier.adHocBuildMarker
        if let existing = storage.identities[identity.kind] {
            precondition(existing == identity, "runner identity already installed with a different value")
            return
        }
        storage.identities[identity.kind] = identity
    }

    /// The OpenConnect runner's.
    public static var installed: RunnerCodeIdentity? { identity(of: .openConnect) }

    public static func identity(of kind: RunnerKind) -> RunnerCodeIdentity? {
        storage.lock.lock()
        defer { storage.lock.unlock() }
        return storage.identities[kind]
    }
}
