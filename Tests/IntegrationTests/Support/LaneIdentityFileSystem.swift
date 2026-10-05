import Darwin
import Foundation
@testable import ZeoVPNHelperCore

/// All actual filesystem primitives are forwarded. Only the root-only owner
/// change maps a valid reserved identity to the real desktop user; stat never
/// reports a virtual owner. Invalid owner requests fail the journey.
final class LaneIdentityFileSystem: LeaseFileSystem, @unchecked Sendable {
    struct OwnerRequest: Equatable {
        let uid: UInt32
        let gid: UInt32
        let accepted: Bool
    }
    private let system = POSIXLeaseFileSystem()
    private let lock = NSLock()
    private var requests: [OwnerRequest] = []
    struct FileObservation {
        let actualOwner: UInt32
        let mode: mode_t
        let bytes: Data
    }
    private var observations: [FileObservation] = []
    var ownerRequests: [OwnerRequest] { lock.withLock { requests } }
    var identityFiles: [FileObservation] { lock.withLock { observations } }

    func changeOwner(_ descriptor: Int32, uid: uid_t, gid: gid_t) throws {
        let accepted = (34_000...34_127).contains(uid) && (34_000...34_127).contains(gid) && uid == gid
        lock.withLock { requests.append(OwnerRequest(uid: uid, gid: gid, accepted: accepted)) }
        guard accepted else { throw LeaseFileSystemError(code: EINVAL) }
        try system.changeOwner(descriptor, uid: getuid(), gid: getgid())
        let status = try system.status(of: descriptor)
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        guard fcntl(descriptor, F_GETPATH, &path) == 0 else { throw LeaseFileSystemError(code: errno) }
        let bytes = try Data(contentsOf: URL(fileURLWithPath: String(cString: path)))
        lock.withLock {
            observations.append(FileObservation(actualOwner: status.ownerUID, mode: status.permissions, bytes: bytes))
        }
    }

    func openRoot(path: String) throws -> Int32 { try system.openRoot(path: path) }
    func openDirectory(in directory: Int32, name: String) throws -> Int32 { try system.openDirectory(in: directory, name: name) }
    func makeDirectory(in directory: Int32, name: String, mode: mode_t) throws { try system.makeDirectory(in: directory, name: name, mode: mode) }
    func setDirectoryMode(in directory: Int32, name: String, mode: mode_t) throws { try system.setDirectoryMode(in: directory, name: name, mode: mode) }
    func status(in directory: Int32, name: String) throws -> LeaseFileStatus? { try system.status(in: directory, name: name) }
    func status(of descriptor: Int32) throws -> LeaseFileStatus { try system.status(of: descriptor) }
    func openFileForReading(in directory: Int32, name: String) throws -> Int32? { try system.openFileForReading(in: directory, name: name) }
    func createFile(in directory: Int32, name: String, mode: mode_t) throws -> Int32 { try system.createFile(in: directory, name: name, mode: mode) }
    func read(_ descriptor: Int32, into buffer: UnsafeMutableRawBufferPointer) throws -> Int { try system.read(descriptor, into: buffer) }
    func write(_ descriptor: Int32, bytes: UnsafeRawBufferPointer) throws { try system.write(descriptor, bytes: bytes) }
    func synchronize(_ descriptor: Int32) throws { try system.synchronize(descriptor) }
    func rename(in directory: Int32, from source: String, to destination: String) throws { try system.rename(in: directory, from: source, to: destination) }
    func removeDirectory(in directory: Int32, name: String) throws { try system.removeDirectory(in: directory, name: name) }
    func removeFile(in directory: Int32, name: String) throws { try system.removeFile(in: directory, name: name) }
    func entries(in directory: Int32) throws -> [String] { try system.entries(in: directory) }
    func close(_ descriptor: Int32) { system.close(descriptor) }
}
