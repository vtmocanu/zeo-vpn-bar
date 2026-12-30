import Darwin
import Foundation
import XPC

/// What the system's session manager holds for one VPN or app proxy
/// configuration, asked by its ID.
public struct NetworkSessionRecord: Equatable, Sendable {
    /// The manager's status for the ID. It answers "disconnected" for an ID
    /// it does not know too, so it means nothing without `values`.
    public let status: Int32
    /// The numbers in the manager's record, nested keys joined by a dot.
    /// The manager has no record for an ID it does not know.
    public let values: [String: Int64]

    public init(status: Int32, values: [String: Int64]) {
        self.status = status
        self.values = values
    }

    /// Exactly the shape seen for a disconnected VPN or app proxy; a
    /// connected proxy read 2, 3 and 4 here. The built-in IPSec client's
    /// record has another shape, not verified yet, so it does not pass.
    public var isDisconnected: Bool {
        status == 1 && values["Status"] == 0 && values["NEStatus"] == 1 && values["SessionState"] == 1
    }
}

/// Runs one request at a time, to its answers or a deadline. The slot is
/// taken before the request holds anything, and late answers release both, so
/// an unresponsive service cannot collect requests.
final class DeadlineRequests: @unchecked Sendable {
    private let lock = NSLock()
    private var busy = false

    /// `start` makes the request, enters the group once for each answer it
    /// awaits, and returns what releases the request.
    func run(timeout: DispatchTimeInterval, start: (DispatchGroup) throws -> @Sendable () -> Void) throws {
        guard lock.withLock({ defer { busy = true }; return !busy }) else { throw QuiescenceFailure("another request is unanswered") }
        let group = DispatchGroup(), release: @Sendable () -> Void
        do { release = try start(group) } catch {
            lock.withLock { busy = false }
            throw error
        }
        if group.wait(timeout: .now() + timeout) == .success {
            release()
            lock.withLock { busy = false }
            return
        }
        // Its own queue: a shared one may be busy for as long as the service.
        group.notify(queue: DispatchQueue(label: "late-answers")) { [self] in
            release()
            lock.withLock { busy = false }
        }
        throw QuiescenceFailure("no answer")
    }
}

/// Reads the records through the system library's session calls. They are
/// not in the SDK, so a missing one, like a late answer, is unreadable.
enum NetworkSessions {
    private typealias Create = @convention(c) (UnsafePointer<UInt8>, Int32) -> OpaquePointer?
    private typealias Release = @convention(c) (OpaquePointer) -> Void
    private typealias GetStatus = @convention(c) (OpaquePointer, DispatchQueue, @escaping @convention(block) (Int32) -> Void) -> Void
    private typealias GetInfo = @convention(c) (OpaquePointer, Int32, DispatchQueue, @escaping @convention(block) (xpc_object_t?) -> Void) -> Void

    private static func symbol<T>(_ name: String, as type: T.Type) -> T? {
        dlsym(UnsafeMutableRawPointer(bitPattern: -2), name).map { unsafeBitCast($0, to: type) }
    }

    private final class Answer: @unchecked Sendable {
        let lock = NSLock()
        var status: Int32?
        var values: [String: Int64]?
    }

    private static let requests = DeadlineRequests()

    static func record(_ id: String, timeout: DispatchTimeInterval = .seconds(5)) throws -> NetworkSessionRecord {
        guard let uuid = UUID(uuidString: id) else { throw QuiescenceFailure("invalid configuration ID") }
        guard let create = symbol("ne_session_create", as: Create.self),
              let release = symbol("ne_session_release", as: Release.self),
              let getStatus = symbol("ne_session_get_status", as: GetStatus.self),
              let getInfo = symbol("ne_session_get_info", as: GetInfo.self) else {
            throw QuiescenceFailure("session calls missing")
        }
        let answer = Answer(), queue = DispatchQueue(label: "network-session-record")
        try requests.run(timeout: timeout) { group in
            // Type 1 covers VPN and app proxy configurations.
            guard let session = withUnsafeBytes(of: uuid.uuid, { create($0.bindMemory(to: UInt8.self).baseAddress!, 1) }) else {
                throw QuiescenceFailure("no session")
            }
            group.enter()
            getStatus(session, queue) { status in
                answer.lock.withLock { answer.status = status }
                group.leave()
            }
            group.enter()
            // Information type 2: the extended status.
            getInfo(session, 2, queue) { object in
                let values = object.flatMap(numbers)
                answer.lock.withLock { answer.values = values }
                group.leave()
            }
            nonisolated(unsafe) let held = session
            return { release(held) }
        }
        return try answer.lock.withLock {
            guard let status = answer.status, let values = answer.values else { throw QuiescenceFailure("no record") }
            return NetworkSessionRecord(status: status, values: values)
        }
    }

    /// The integers in a dictionary; nil for anything else.
    static func numbers(in object: xpc_object_t) -> [String: Int64]? {
        guard xpc_get_type(object) == XPC_TYPE_DICTIONARY else { return nil }
        var values: [String: Int64] = [:]
        xpc_dictionary_apply(object) { key, value in
            let name = String(cString: key), type = xpc_get_type(value)
            if type == XPC_TYPE_INT64 {
                values[name] = xpc_int64_get_value(value)
            } else if type == XPC_TYPE_UINT64 {
                values[name] = Int64(clamping: xpc_uint64_get_value(value))
            } else if type == XPC_TYPE_DICTIONARY, let nested = numbers(in: value) {
                for (inner, number) in nested { values[name + "." + inner] = number }
            }
            return true
        }
        return values
    }
}
