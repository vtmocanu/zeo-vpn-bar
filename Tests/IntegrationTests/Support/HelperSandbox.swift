import Darwin
import Foundation
import HelperClient
import PrivilegedIPC
import PrivilegedIPCCodec
@testable import ZeoVPNHelperCore

/// Capability bytes an integration test can recognize: call `n` fills every
/// byte with `seed + n`, so each lease gets a distinct, known capability.
final class SentinelRandomSource: CapabilityRandomSource, @unchecked Sendable {
    private let lock = NSLock()
    private let seed: UInt8
    private var calls = 0

    init(seed: UInt8 = 0xA0) {
        self.seed = seed
    }

    /// The capability the `n`th fill (from 0) produced.
    func capability(_ n: Int) -> [UInt8] {
        [UInt8](repeating: seed &+ UInt8(truncatingIfNeeded: n), count: LeaseCapability.byteCount)
    }

    var fillCount: Int { lock.withLock { calls } }

    func fill(_ buffer: UnsafeMutableRawBufferPointer) -> Bool {
        lock.withLock {
            let value = seed &+ UInt8(truncatingIfNeeded: calls)
            calls += 1
            for index in buffer.indices { buffer[index] = value }
            return true
        }
    }
}

/// Every frame the client exchanged with the helper, in order.
final class WireLog: @unchecked Sendable {
    struct Exchange {
        let operation: PrivilegedIPCOperation?
        let request: Data
        let response: Data?
        let transportErrorCode: Int?
    }

    private let lock = NSLock()
    private var entries: [Exchange] = []
    private var planted: (after: PrivilegedIPCOperation, bytes: Data)?

    /// For a control: records the bytes as a request of their own, once, right
    /// after the first exchange of that operation.
    func plant(_ bytes: Data, after operation: PrivilegedIPCOperation) { lock.withLock { planted = (operation, bytes) } }
    var isPlantOwed: Bool { lock.withLock { planted != nil } }

    var exchanges: [Exchange] { lock.withLock { entries } }

    /// Engine frames can borrow SecretBytes through Data(bytesNoCopy:).
    /// Data's ordinary value copy then cannot protect against that owner's
    /// explicit wipe. Copy the bytes into an independent allocation.
    static func snapshot(_ bytes: Data) -> Data {
        bytes.withUnsafeBytes { buffer in
            guard !buffer.isEmpty else { return Data() }
            return Data(bytes: buffer.baseAddress!, count: buffer.count)
        }
    }

    func record(_ request: Data, _ response: Data?, error: NSError? = nil) {
        var operation: PrivilegedIPCOperation?
        if case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(request),
           case .known(let known) = frame.operation {
            operation = known
        }
        let ownRequest = Self.snapshot(request)
        let ownResponse = response.map(Self.snapshot)
        lock.withLock {
            entries.append(Exchange(operation: operation, request: ownRequest, response: ownResponse,
                                    transportErrorCode: error?.code))
            if let plant = planted, plant.after == operation {
                planted = nil
                entries.append(Exchange(operation: nil, request: plant.bytes, response: Data("{}".utf8), transportErrorCode: nil))
            }
        }
    }
}

/// A real `LeaseCoordinator` rooted in a private temporary directory, owned by
/// the current (non-root) user, and served by the production router.
///
/// The base path is resolved with `realpath` because the system temporary
/// directory sits behind a symlink, which the lease store's no-follow opens
/// reject.
final class HelperSandbox: @unchecked Sendable {
    let base: String
    let root: String
    let random: SentinelRandomSource
    let wire = WireLog()
    private let lock = NSLock()
    private var currentCoordinator: LeaseCoordinator
    private var currentRouter: HelperRequestRouter
    private var down = false
    private let engineEnvironment: EngineEnvironment
    private let fileSystem: any LeaseFileSystem

    init(
        random: SentinelRandomSource = SentinelRandomSource(),
        fileSystem: any LeaseFileSystem = POSIXLeaseFileSystem(),
        engineEnvironment: (@Sendable (String) throws -> EngineEnvironment)? = nil
    ) throws {
        let temporary = FileManager.default.temporaryDirectory
            .appendingPathComponent("zeo-integration-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(
            at: temporary,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: NSNumber(value: Int16(0o700))]
        )
        guard let resolved = realpath(temporary.path, nil) else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        base = String(cString: resolved)
        free(resolved)
        root = base + "/store"
        self.random = random
        self.fileSystem = fileSystem
        self.engineEnvironment = try engineEnvironment?(base) ?? .unavailable
        currentCoordinator = Self.makeCoordinator(root: root, random: random,
            environment: self.engineEnvironment, fileSystem: fileSystem)
        currentRouter = HelperServiceFactory.makeRouter(sharing: currentCoordinator)
    }

    deinit {
        try? FileManager.default.removeItem(atPath: base)
    }

    var coordinator: LeaseCoordinator { lock.withLock { currentCoordinator } }
    var router: HelperRequestRouter { lock.withLock { currentRouter } }

    /// While true, every client transport call fails before reaching the
    /// router, as an unreachable helper would.
    var isTransportDown: Bool {
        get { lock.withLock { down } }
        set { lock.withLock { down = newValue } }
    }

    private static func makeCoordinator(
        root: String, random: CapabilityRandomSource, environment: EngineEnvironment, fileSystem: any LeaseFileSystem
    ) -> LeaseCoordinator {
        LeaseCoordinator(
            root: root,
            expectedOwnerUID: getuid(),
            random: random,
            fileSystem: fileSystem,
            engineEnvironment: environment
        )
    }

    /// Simulates a helper restart: a fresh coordinator and router over the same
    /// root, as the daemon builds them at launch. The new router has not
    /// negotiated with any client.
    func restart() {
        let coordinator = Self.makeCoordinator(root: root, random: random,
            environment: engineEnvironment, fileSystem: fileSystem)
        let router = HelperServiceFactory.makeRouter(sharing: coordinator)
        lock.withLock {
            currentCoordinator = coordinator
            currentRouter = router
        }
    }

    /// Ends the app's connection and opens a new one to the same helper, which
    /// has not negotiated yet.
    func reconnect() {
        let router = HelperServiceFactory.makeRouter(sharing: coordinator)
        self.router.connectionInvalidated()
        lock.withLock { currentRouter = router }
    }

    /// A client whose transport hands each request to the current router and
    /// records the exchange.
    func client(supportedProtocolVersions: [UInt16] = PrivilegedIPCWireContract.supportedProtocolVersions) throws -> PrivilegedHelperClient {
        try PrivilegedHelperClient(
            transport: InProcessTransport { [self] request in
                if isTransportDown {
                    let error = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED))
                    wire.record(request, nil, error: error)
                    return (nil, error)
                }
                let snapshot = WireLog.snapshot(request)
                let (response, error) = router.handle(request)
                wire.record(snapshot, response, error: error)
                return (response, error)
            },
            supportedProtocolVersions: supportedProtocolVersions
        )
    }

    /// The helper's own view of its leases.
    var health: HealthResult { coordinator.currentHealth() }
}
