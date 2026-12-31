import Darwin
import Foundation
import FixtureDNSRecord
import PrivilegedIPC
import VPNCore

/// The helper's on-disk lease state beneath one compiled-in root.
///
/// The root is opened once with `O_NOFOLLOW_ANY` and every later operation is
/// relative to the kept descriptors. The path string is resolved only while
/// opening: the root itself, and, when it is missing, its parent to create it.
/// Opening verifies ownership and permissions of the root and `leases/` and
/// never repairs them: a pre-existing entry with the wrong owner or mode fails
/// closed. Missing directories are created owner-only.
final class LeaseStore {
    static let journalName = "journal.json"
    static let journalTemporaryName = "journal.json.tmp"
    static let leasesDirectoryName = "leases"
    static let engineIdentityFileName = "client.p12"
    static let engineIdentityFileMode: mode_t = 0o400
    static let directoryMode: mode_t = 0o700
    static let fileMode: mode_t = 0o600

    enum OpenError: Error, Equatable {
        case unverifiableRoot
        case unverifiableLeasesDirectory
    }

    /// The result of reading `journal.json`.
    enum JournalRead: Equatable {
        case missing
        case bytes(Data)
        case oversized
        case notRegularFile
    }

    /// What the ownership check found for a lease directory.
    enum DirectoryState: Equatable {
        case owned
        case absent
        case foreign
    }

    let fileSystem: LeaseFileSystem
    let expectedOwnerUID: uid_t
    private let rootFD: Int32
    private let leasesFD: Int32

    private init(fileSystem: LeaseFileSystem, expectedOwnerUID: uid_t, rootFD: Int32, leasesFD: Int32) {
        self.fileSystem = fileSystem
        self.expectedOwnerUID = expectedOwnerUID
        self.rootFD = rootFD
        self.leasesFD = leasesFD
    }

    deinit {
        fileSystem.close(leasesFD)
        fileSystem.close(rootFD)
    }

    /// Opens, creating if missing, and verifies the root and `leases/`.
    static func open(root: String, expectedOwnerUID: uid_t, fileSystem: LeaseFileSystem) throws -> LeaseStore {
        let rootFD = try openRoot(root, fileSystem: fileSystem)
        guard isPrivateDirectory(try? fileSystem.status(of: rootFD), owner: expectedOwnerUID) else {
            fileSystem.close(rootFD)
            throw OpenError.unverifiableRoot
        }
        let leasesFD: Int32
        do {
            leasesFD = try openLeases(in: rootFD, fileSystem: fileSystem)
        } catch {
            fileSystem.close(rootFD)
            throw OpenError.unverifiableLeasesDirectory
        }
        guard isPrivateDirectory(try? fileSystem.status(of: leasesFD), owner: expectedOwnerUID) else {
            fileSystem.close(leasesFD)
            fileSystem.close(rootFD)
            throw OpenError.unverifiableLeasesDirectory
        }
        return LeaseStore(fileSystem: fileSystem, expectedOwnerUID: expectedOwnerUID, rootFD: rootFD, leasesFD: leasesFD)
    }

    private static func openRoot(_ root: String, fileSystem: LeaseFileSystem) throws -> Int32 {
        do {
            return try fileSystem.openRoot(path: root)
        } catch let error as LeaseFileSystemError where error.code == ENOENT {
            // Create only the final component; its parent must already exist and
            // is itself opened without following any symlink.
            let url = URL(fileURLWithPath: root)
            let name = url.lastPathComponent
            let parent = url.deletingLastPathComponent().path
            guard !name.isEmpty, name != "/", let parentFD = try? fileSystem.openRoot(path: parent) else {
                throw OpenError.unverifiableRoot
            }
            defer { fileSystem.close(parentFD) }
            do {
                try fileSystem.makeDirectory(in: parentFD, name: name, mode: directoryMode)
                try fileSystem.setDirectoryMode(in: parentFD, name: name, mode: directoryMode)
            } catch let error as LeaseFileSystemError where error.code == EEXIST {
                // Lost a race with another creator; verification below decides.
            } catch {
                throw OpenError.unverifiableRoot
            }
            guard let rootFD = try? fileSystem.openRoot(path: root) else {
                throw OpenError.unverifiableRoot
            }
            return rootFD
        } catch {
            throw OpenError.unverifiableRoot
        }
    }

    private static func openLeases(in rootFD: Int32, fileSystem: LeaseFileSystem) throws -> Int32 {
        if try fileSystem.status(in: rootFD, name: leasesDirectoryName) == nil {
            do {
                try fileSystem.makeDirectory(in: rootFD, name: leasesDirectoryName, mode: directoryMode)
                try fileSystem.setDirectoryMode(in: rootFD, name: leasesDirectoryName, mode: directoryMode)
            } catch let error as LeaseFileSystemError where error.code == EEXIST {
                // Verified below.
            }
        }
        return try fileSystem.openDirectory(in: rootFD, name: leasesDirectoryName)
    }

    private static func isPrivateDirectory(_ status: LeaseFileStatus?, owner: uid_t) -> Bool {
        guard let status else { return false }
        return status.isDirectory && status.ownerUID == owner && status.permissions & 0o077 == 0
    }

    // MARK: Fixture DNS activation

    #if ZEOVPN_ROUTE_SLICE
    static let fixtureDirectoryName = "fixture-dns"
    static let fixtureActivationName = "activation.json"
    static let pilotDirectoryName = "dns-pilot"
    static let pilotGrantName = "grant.json"

    /// The activation file's bytes, read relative to the kept root: the
    /// directory must be a private directory of the store's owner, the file a
    /// regular `0600` file of that owner with one link. Only a missing
    /// directory or file is `.absent`; anything else is a refusal.
    func readFixtureActivation() -> FixtureActivationFile {
        readPrivateRecord(directory: Self.fixtureDirectoryName, name: Self.fixtureActivationName, limit: FixtureDNSActivation.maximumBytes)
    }

    /// The DNS pilot grant's bytes, under the same checks. Nil when its
    /// directory does not exist: the pilot was never armed on this Mac.
    func readPilotGrant() -> FixtureActivationFile? {
        do {
            guard try fileSystem.status(in: rootFD, name: Self.pilotDirectoryName) != nil else { return nil }
        } catch { return .refused(.io) }
        return readPrivateRecord(directory: Self.pilotDirectoryName, name: Self.pilotGrantName, limit: DNSPilotGrant.maximumBytes)
    }

    /// Replaces one profile's proposal atomically. Only into the existing,
    /// private pilot directory: the helper never arms the pilot itself.
    /// Runs in the network section, so it never waits: while the
    /// administrator's command holds the directory it leaves nothing.
    /// False when nothing was committed.
    func writePilotProposal(_ proposal: DNSPilotProposal) -> Bool {
        let name = DNSPilotProposal.fileName(for: proposal.subject.profileID.rawValue), temporary = name + ".new"
        guard let data = try? proposal.encoded(), data.count <= DNSPilotProposal.maximumBytes,
              let directory = try? fileSystem.openDirectory(in: rootFD, name: Self.pilotDirectoryName) else { return false }
        defer { fileSystem.close(directory) }
        guard Self.isPrivateDirectory(try? fileSystem.status(of: directory), owner: expectedOwnerUID),
              fileSystem.tryLock(directory) else { return false }
        try? fileSystem.removeFile(in: directory, name: temporary)
        guard let fd = try? fileSystem.createFile(in: directory, name: temporary, mode: Self.fileMode) else { return false }
        do {
            defer { fileSystem.close(fd) }
            try data.withUnsafeBytes { try fileSystem.write(fd, bytes: $0) }
            try fileSystem.synchronize(fd)
            try fileSystem.rename(in: directory, from: temporary, to: name)
        } catch {
            try? fileSystem.removeFile(in: directory, name: temporary)
            return false
        }
        return true
    }

    /// Removes this user's proposal for the profile, and nothing that does
    /// not read as one. Never waits, like the write; what stays is safe, it
    /// only has to be answered.
    func removePilotProposal(uid: UInt32, profileID: ProfileID) {
        let name = DNSPilotProposal.fileName(for: profileID.rawValue)
        guard let directory = try? fileSystem.openDirectory(in: rootFD, name: Self.pilotDirectoryName) else { return }
        defer { fileSystem.close(directory) }
        guard Self.isPrivateDirectory(try? fileSystem.status(of: directory), owner: expectedOwnerUID), fileSystem.tryLock(directory),
              case .bytes(let data) = readPrivateRecord(directory: Self.pilotDirectoryName, name: name, limit: DNSPilotProposal.maximumBytes),
              let proposal = DNSPilotProposal.parse(data), proposal.uid == uid, proposal.subject.profileID == profileID else { return }
        try? fileSystem.removeFile(in: directory, name: name)
    }

    // MARK: Approvals of names in the app

    static let approvalDirectoryName = "dns-approvals"
    /// For each user, far above the VPNs one approves in a lifetime; a bound
    /// on what an app can fill. None is ever dropped: a decision to take back
    /// has to stand when an administrator's grant comes back.
    static let maximumApprovals = 256

    /// One user's decision about one profile, under the same checks. Only a
    /// missing directory or file is `.absent`.
    func readApproval(uid: UInt32, profileID: ProfileID) -> FixtureActivationFile {
        readPrivateRecord(directory: Self.approvalDirectoryName, name: DNSApproval.fileName(uid: uid, profileID: profileID), limit: DNSApproval.maximumBytes)
    }

    enum ApprovalWrite: Equatable, Sendable {
        /// On disk.
        case saved
        /// The earlier state stands.
        case unchanged
        /// The earlier state stands: the user has no room for one more VPN.
        case full
        /// It counts now, but a power loss could bring the earlier one back.
        case uncertain
    }

    /// Replaces it atomically, making the directory if needed.
    /// `always`: also when the user has no room left.
    func writeApproval(_ approval: DNSApproval, always: Bool = false) -> ApprovalWrite {
        let name = DNSApproval.fileName(uid: approval.uid, profileID: approval.profileID), temporary = "approval.new"
        guard let data = try? approval.encoded(), data.count <= DNSApproval.maximumBytes, let directory = openApprovals() else { return .unchanged }
        defer { fileSystem.close(directory) }
        try? fileSystem.removeFile(in: directory, name: temporary)
        guard let names = try? fileSystem.entries(in: directory) else { return .unchanged }
        guard always || names.contains(name) || names.count(where: { $0.hasPrefix("approval-\(approval.uid)-") }) < Self.maximumApprovals else { return .full }
        guard let fd = try? fileSystem.createFile(in: directory, name: temporary, mode: Self.fileMode) else { return .unchanged }
        do {
            defer { fileSystem.close(fd) }
            try data.withUnsafeBytes { try fileSystem.write(fd, bytes: $0) }
            try fileSystem.synchronize(fd)
            try fileSystem.rename(in: directory, from: temporary, to: name)
        } catch {
            try? fileSystem.removeFile(in: directory, name: temporary)
            return .unchanged
        }
        return (try? fileSystem.synchronize(directory)) != nil ? .saved : .uncertain
    }

    /// `uncertain`: it counts now, but may be gone after a power loss.
    enum TakingBack: Equatable, Sendable { case takenBack, uncertain, absent, notSaved }

    /// Whether an administrator's grant can count for the profile.
    enum GrantConcern: Equatable, Sendable { case none, named, unknown }

    /// The decision is written down, never only deleted: a grant that names
    /// the profile, or comes back later, would count again without it.
    /// Nothing is written for a profile that has neither a decision nor such
    /// a grant, so asking for many of them fills nothing. For one that a
    /// grant names there is always room.
    func takeBackApproval(uid: UInt32, profileID: ProfileID, now: Int64, grant: GrantConcern) -> TakingBack {
        if grant == .none, readApproval(uid: uid, profileID: profileID) == .absent { return .absent }
        guard let record = DNSApproval(uid: uid, profileID: profileID, decidedAt: now, decision: .takenBack) else { return .notSaved }
        return switch writeApproval(record, always: grant == .named) {
        case .saved: .takenBack
        case .uncertain: .uncertain
        case .unchanged, .full: .notSaved
        }
    }

    /// The private directory of the store's owner, made if missing, or nil.
    private func openApprovals() -> Int32? {
        let name = Self.approvalDirectoryName
        do {
            if try fileSystem.status(in: rootFD, name: name) == nil {
                try fileSystem.makeDirectory(in: rootFD, name: name, mode: Self.directoryMode)
                try fileSystem.setDirectoryMode(in: rootFD, name: name, mode: Self.directoryMode)
                try fileSystem.synchronize(rootFD)
            }
            let directory = try fileSystem.openDirectory(in: rootFD, name: name)
            guard Self.isPrivateDirectory(try? fileSystem.status(of: directory), owner: expectedOwnerUID) else {
                fileSystem.close(directory)
                return nil
            }
            return directory
        } catch { return nil }
    }

    private func readPrivateRecord(directory directoryName: String, name: String, limit: Int) -> FixtureActivationFile {
        let directory: Int32
        do {
            directory = try fileSystem.openDirectory(in: rootFD, name: directoryName)
        } catch let error as LeaseFileSystemError where error.code == ENOENT {
            return .absent
        } catch let error as LeaseFileSystemError where error.code == ENOTDIR || error.code == ELOOP {
            return .refused(.wrongType)
        } catch {
            return .refused(.io)
        }
        defer { fileSystem.close(directory) }
        guard let directoryStatus = try? fileSystem.status(of: directory) else { return .refused(.io) }
        guard directoryStatus.isDirectory else { return .refused(.wrongType) }
        guard directoryStatus.ownerUID == expectedOwnerUID else { return .refused(.wrongOwner) }
        guard directoryStatus.permissions & 0o077 == 0 else { return .refused(.wrongMode) }
        let fd: Int32
        do {
            guard let opened = try fileSystem.openFileForReading(in: directory, name: name) else { return .absent }
            fd = opened
        } catch let error as LeaseFileSystemError where error.code == ELOOP {
            return .refused(.wrongType)
        } catch {
            return .refused(.io)
        }
        defer { fileSystem.close(fd) }
        guard let status = try? fileSystem.status(of: fd) else { return .refused(.io) }
        guard status.isRegularFile else { return .refused(.wrongType) }
        guard status.ownerUID == expectedOwnerUID else { return .refused(.wrongOwner) }
        guard status.permissions == Self.fileMode else { return .refused(.wrongMode) }
        guard status.linkCount == 1 else { return .refused(.linked) }
        var collected = Data()
        var chunk = [UInt8](repeating: 0, count: limit + 1)
        while true {
            let wanted = limit + 1 - collected.count
            let count: Int
            do {
                count = try chunk.withUnsafeMutableBytes {
                    try fileSystem.read(fd, into: UnsafeMutableRawBufferPointer(rebasing: $0[0..<wanted]))
                }
            } catch {
                return .refused(.io)
            }
            if count == 0 { break }
            collected.append(contentsOf: chunk[0..<count])
            if collected.count > limit { return .refused(.tooLarge) }
        }
        return .bytes(collected)
    }
    #endif

    // MARK: Journal

    /// Reads the journal with a bounded loop that counts the bytes actually
    /// read, never trusting the reported size, and never reads more than one
    /// byte past the limit. A non-regular file (a FIFO, a device) is refused
    /// without blocking.
    func readJournal() throws -> JournalRead {
        guard let fd = try fileSystem.openFileForReading(in: rootFD, name: Self.journalName) else {
            return .missing
        }
        defer { fileSystem.close(fd) }
        guard try fileSystem.status(of: fd).isRegularFile else { return .notRegularFile }

        let limit = LeaseJournalSnapshot.maximumByteCount
        var collected = Data()
        var chunk = [UInt8](repeating: 0, count: 65_536)
        while true {
            let wanted = min(chunk.count, limit + 1 - collected.count)
            let count = try chunk.withUnsafeMutableBytes {
                try fileSystem.read(fd, into: UnsafeMutableRawBufferPointer(rebasing: $0[0..<wanted]))
            }
            if count == 0 { break }
            collected.append(contentsOf: chunk[0..<count])
            if collected.count > limit { return .oversized }
        }
        return .bytes(collected)
    }

    /// Replaces the journal atomically: exclusive temp file, full sync, rename,
    /// then sync the root directory. Throws only when the write is not
    /// committed; once the rename succeeds the new journal is in place, so a
    /// failed directory sync afterwards does not undo it.
    func writeJournal(_ data: Data) throws {
        removeStaleTemporaryJournal()
        let fd = try fileSystem.createFile(in: rootFD, name: Self.journalTemporaryName, mode: Self.fileMode)
        do {
            try data.withUnsafeBytes { try fileSystem.write(fd, bytes: $0) }
            try fileSystem.synchronize(fd)
        } catch {
            fileSystem.close(fd)
            try? fileSystem.removeFile(in: rootFD, name: Self.journalTemporaryName)
            throw error
        }
        fileSystem.close(fd)
        do {
            try fileSystem.rename(in: rootFD, from: Self.journalTemporaryName, to: Self.journalName)
        } catch {
            try? fileSystem.removeFile(in: rootFD, name: Self.journalTemporaryName)
            throw error
        }
        try? fileSystem.synchronize(rootFD)
    }

    /// Deletes a temp journal left by an interrupted write. Its absence is fine.
    func removeStaleTemporaryJournal() {
        try? fileSystem.removeFile(in: rootFD, name: Self.journalTemporaryName)
    }

    // MARK: Lease directories

    /// Creates the lease directory with mode exactly 0700, independent of the
    /// process umask. If the mode cannot be set the directory is removed again.
    func makeLeaseDirectory(_ leaseID: LeaseID) throws {
        try fileSystem.makeDirectory(in: leasesFD, name: leaseID.rawValue, mode: Self.directoryMode)
        do {
            try fileSystem.setDirectoryMode(in: leasesFD, name: leaseID.rawValue, mode: Self.directoryMode)
        } catch {
            try? fileSystem.removeDirectory(in: leasesFD, name: leaseID.rawValue)
            throw error
        }
    }

    /// Ownership check: a real directory, owned by the expected UID, mode exactly
    /// 0700. The name comes from a parsed `LeaseID`, so it cannot traverse.
    func directoryState(_ leaseID: LeaseID) throws -> DirectoryState {
        guard let status = try fileSystem.status(in: leasesFD, name: leaseID.rawValue) else {
            return .absent
        }
        guard status.isDirectory,
              status.ownerUID == expectedOwnerUID,
              status.permissions == Self.directoryMode
        else {
            return .foreign
        }
        return .owned
    }

    // MARK: Engine identity file

    /// Writes `client.p12` inside the lease directory with descriptor-relative,
    /// no-follow operations: a brand-new file (a stale one is unlinked first),
    /// mode 0400, owned by the engine's UID and GID. Returns a fresh read-only
    /// descriptor at offset 0, opened after the owner change, which the
    /// helper never reads from.
    func writeEngineIdentityFile(_ leaseID: LeaseID, bytes: UnsafeRawBufferPointer, uid: uid_t, gid: gid_t) throws -> Int32 {
        guard try directoryState(leaseID) == .owned else { throw LeaseFileSystemError(code: EPERM) }
        let directory = try fileSystem.openDirectory(in: leasesFD, name: leaseID.rawValue)
        defer { fileSystem.close(directory) }
        do {
            try fileSystem.removeFile(in: directory, name: Self.engineIdentityFileName)
        } catch let error as LeaseFileSystemError where error.code == ENOENT {
            // Nothing stale.
        }
        let writer = try fileSystem.createFile(in: directory, name: Self.engineIdentityFileName, mode: Self.engineIdentityFileMode)
        do {
            try fileSystem.write(writer, bytes: bytes)
            try fileSystem.changeOwner(writer, uid: uid, gid: gid)
        } catch {
            fileSystem.close(writer)
            try? fileSystem.removeFile(in: directory, name: Self.engineIdentityFileName)
            throw error
        }
        fileSystem.close(writer)
        guard let reader = try fileSystem.openFileForReading(in: directory, name: Self.engineIdentityFileName) else {
            throw LeaseFileSystemError(code: ENOENT)
        }
        guard let status = try? fileSystem.status(of: reader),
              status.isRegularFile,
              status.permissions == Self.engineIdentityFileMode
        else {
            fileSystem.close(reader)
            try? fileSystem.removeFile(in: directory, name: Self.engineIdentityFileName)
            throw LeaseFileSystemError(code: EPERM)
        }
        return reader
    }

    /// Unlinks `client.p12` by its fixed name. An absent file or lease
    /// directory is success.
    func removeEngineIdentityFile(_ leaseID: LeaseID) throws {
        let directory: Int32
        do {
            directory = try fileSystem.openDirectory(in: leasesFD, name: leaseID.rawValue)
        } catch let error as LeaseFileSystemError where error.code == ENOENT {
            return
        }
        defer { fileSystem.close(directory) }
        do {
            try fileSystem.removeFile(in: directory, name: Self.engineIdentityFileName)
        } catch let error as LeaseFileSystemError where error.code == ENOENT {
            return
        }
    }

    /// Non-recursive removal; a non-empty directory fails.
    func removeLeaseDirectory(_ leaseID: LeaseID) throws {
        try fileSystem.removeDirectory(in: leasesFD, name: leaseID.rawValue)
    }

    /// The entries of `leases/`: names that parse as canonical lease IDs,
    /// sorted, and a count of every other entry.
    func leaseDirectoryListing() throws -> (leaseIDs: [LeaseID], otherEntryCount: Int) {
        let names = try fileSystem.entries(in: leasesFD)
        let leaseIDs = names.compactMap(LeaseID.init(rawValue:)).sorted { $0.rawValue < $1.rawValue }
        return (leaseIDs, names.count - leaseIDs.count)
    }

    func hasLeaseDirectoryEntries() throws -> Bool {
        try !fileSystem.entries(in: leasesFD).isEmpty
    }
}
