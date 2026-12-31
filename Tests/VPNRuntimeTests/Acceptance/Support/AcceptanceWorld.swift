import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

extension Acceptance {
    // Neutral identities only: no real hosts, organisations, or credentials.
    static let idA = ProfileID(rawValue: "a0a0a0a0-0000-4000-8000-00000000000a")!
    static let idB = ProfileID(rawValue: "b0b0b0b0-0000-4000-8000-00000000000b")!
    static let nameA = "Profile A"
    static let nameB = "Profile B"
    static let hostA = "vpn-a.example.com"
    static let hostB = "vpn-b.example.net"

    /// Distinct per-profile sentinels so a cross-profile leak is attributable.
    static let savedA: [UInt8] = Array("acc-sentinel-saved-a-4f19c2".utf8)
    static let savedB: [UInt8] = Array("acc-sentinel-saved-b-80d7e5".utf8)
    static let replacementA: [UInt8] = Array("acc-sentinel-replace-a-61b3".utf8)
    static let typedB: [UInt8] = Array("acc-sentinel-typed-b-2ac9".utf8)

    static func profile(_ id: ProfileID, _ name: String, host: String, backend: VPNBackend = .openConnect) -> VPNProfile {
        try! VPNProfile(
            id: id,
            displayName: name,
            backend: backend,
            endpoints: [try! VPNEndpoint(host: host, port: 443)]
        )
    }

    static var profileA: VPNProfile { profile(idA, nameA, host: hostA) }
    static var profileB: VPNProfile { profile(idB, nameB, host: hostB) }

    /// Every state the coordinator emits, in order, across all profiles.
    final class StateLog: @unchecked Sendable {
        private let lock = NSLock()
        private var entries: [(ProfileID, ProfileRuntimeState)] = []
        private var hold: (id: ProfileID, state: ProfileRuntimeState, release: DispatchSemaphore)?
        private var held = false

        /// The observer runs synchronously on the publishing runtime, so holding
        /// it pins that runtime mid-job: work sent to it queues in order until
        /// ``releaseHold()``.
        var observer: RuntimeStateObserver {
            { [self] id, state in
                let release: DispatchSemaphore? = lock.withLock {
                    entries.append((id, state))
                    guard let hold, hold.id == id, hold.state == state else { return nil }
                    self.hold = nil
                    held = true
                    return hold.release
                }
                // A test's time limit cannot end a blocked thread.
                if let release, release.wait(timeout: .now() + 30) == .timedOut {
                    Issue.record("the held runtime was never released")
                }
            }
        }

        /// Arms a one-shot hold on the next publish of `state` for `id`.
        func holdOnce(_ id: ProfileID, at state: ProfileRuntimeState) -> DispatchSemaphore {
            let release = DispatchSemaphore(value: 0)
            lock.withLock { hold = (id, state, release) }
            return release
        }

        var holdReached: Bool { lock.withLock { held } }

        var all: [(ProfileID, ProfileRuntimeState)] { lock.withLock { entries } }
        var count: Int { lock.withLock { entries.count } }

        func states(_ id: ProfileID) -> [ProfileRuntimeState] {
            lock.withLock { entries.filter { $0.0 == id }.map(\.1) }
        }

        func states(_ id: ProfileID, after index: Int) -> [ProfileRuntimeState] {
            lock.withLock { entries.dropFirst(index).filter { $0.0 == id }.map(\.1) }
        }
    }

    /// A coordinator over a temp-dir ProfileStore, the in-memory credential
    /// backend, the scripted helper, the scripted engine, and a manual clock.
    struct World {
        let base: URL
        let paths: ProfileStorePaths
        let store: ProfileStore
        let backend: InMemoryCredentialBackend
        let credentials: CredentialStore
        let helper: Helper
        let engine: Engine
        let clock: TestClock
        let log: StateLog
        let coordinator: RuntimeCoordinator

        var storeDirectory: URL { base.appendingPathComponent("ProfileStore", isDirectory: true) }
        var manifestFile: URL { storeDirectory.appendingPathComponent("cleanup-manifest.json") }

        static func make(
            profiles: [VPNProfile] = [Acceptance.profileA, Acceptance.profileB],
            engine: Engine = Engine(),
            installEngine: Bool = true,
            timeouts: RuntimeTimeouts = .default,
            beforeLoad: (URL) throws -> Void = { _ in }
        ) async throws -> World {
            let base = FileManager.default.temporaryDirectory
                .appendingPathComponent("vpnruntime-acceptance-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
            let paths = ProfileStorePaths(baseDirectory: base)
            let seed = ProfileStore(paths: paths)
            try await seed.load()
            for profile in profiles { try await seed.upsert(profile) }
            try beforeLoad(base.appendingPathComponent("ProfileStore", isDirectory: true))
            let store = ProfileStore(paths: paths)
            try await store.load()
            return assemble(
                base: base,
                store: store,
                backend: InMemoryCredentialBackend(),
                helper: Helper(),
                engine: engine,
                installEngine: installEngine,
                timeouts: timeouts
            )
        }

        private static func assemble(
            base: URL,
            store: ProfileStore,
            backend: InMemoryCredentialBackend,
            helper: Helper,
            engine: Engine,
            installEngine: Bool,
            timeouts: RuntimeTimeouts
        ) -> World {
            let clock = TestClock()
            let log = StateLog()
            let credentials = CredentialStore(backend: backend)
            let coordinator = RuntimeCoordinator(
                profileStore: store,
                credentialStore: credentials,
                helper: helper,
                adapters: installEngine ? EngineAdapterRegistry(adapters: [engine]) : .none,
                clock: clock,
                timeouts: timeouts,
                observer: log.observer
            )
            return World(
                base: base,
                paths: ProfileStorePaths(baseDirectory: base),
                store: store,
                backend: backend,
                credentials: credentials,
                helper: helper,
                engine: engine,
                clock: clock,
                log: log,
                coordinator: coordinator
            )
        }

        /// An application restart: a fresh ProfileStore and CredentialStore over
        /// the same files and Keychain, a fresh coordinator, the same helper
        /// daemon. The previous coordinator is abandoned, as a crashed process is.
        func restarted() async throws -> World {
            let store = ProfileStore(paths: paths)
            try await store.load()
            return Self.assemble(
                base: base,
                store: store,
                backend: backend,
                helper: helper,
                engine: engine,
                installEngine: true,
                timeouts: .default
            )
        }

        /// A second, independent ProfileStore reading the files on disk now.
        func diskStore() async throws -> ProfileStore {
            let store = ProfileStore(paths: paths)
            try await store.load()
            return store
        }

        func key(_ id: ProfileID, _ slot: CredentialSlotID = Acceptance.loginPassword) -> CredentialItemKey {
            CredentialItemKey(profileID: id, slotID: slot)
        }

        /// The binding of the stored profile, or of a fixture once it is gone.
        func binding(_ id: ProfileID) async throws -> CredentialBinding {
            CredentialBinding(profile: try await store.profile(id: id) ?? Acceptance.profileA)
        }

        func seed(_ bytes: [UInt8], _ id: ProfileID, _ slot: CredentialSlotID = Acceptance.loginPassword) async throws {
            try await credentials.save(
                profileID: id,
                descriptor: Acceptance.descriptor(slot),
                binding: binding(id),
                secret: SecretBytes(copying: bytes)
            )
        }

        func stored(_ id: ProfileID, _ slot: CredentialSlotID = Acceptance.loginPassword) -> [UInt8]? {
            backend.storedBytes(key(id, slot))
        }

        /// Backend writes (add / update / delete / deleteAll) after `index`.
        func writes(after index: Int = 0) -> [InMemoryCredentialBackend.Operation] {
            backend.operations.dropFirst(index).filter {
                switch $0 {
                case .add, .update, .delete, .deleteAll: return true
                case .exists, .copy: return false
                }
            }
        }

        func state(_ id: ProfileID) async -> ProfileRuntimeState {
            await coordinator.state(of: id)
        }

        @discardableResult
        func reach(
            _ id: ProfileID,
            within bound: Duration = .seconds(30),
            _ match: @escaping @Sendable (ProfileRuntimeState) -> Bool
        ) async -> Bool {
            let coordinator = self.coordinator
            return await Acceptance.eventually(within: bound) { match(await coordinator.state(of: id)) }
        }

        /// Waits until the engine has started a session for `attemptID`.
        func startedSession(_ attemptID: AttemptID) async -> Session? {
            let engine = self.engine
            _ = await Acceptance.eventually {
                engine.sessions.contains { $0.attemptID == attemptID && $0.startCount > 0 }
            }
            return engine.sessions.first { $0.attemptID == attemptID && $0.startCount > 0 }
        }

        /// Connects with saved credentials and drives the engine to `connected`.
        func connectFully(_ id: ProfileID) async throws -> (AttemptID, Session?) {
            let attempt = try await coordinator.connect(profileID: id)
            let session = await startedSession(attempt)
            session?.emit(.authenticated)
            session?.emit(.connected)
            await reach(id) { $0 == .connected(attempt) }
            return (attempt, session)
        }

        /// Makes every atomic write of the named store file fail, through public
        /// behaviour only: the original is moved aside and a non-empty directory
        /// takes its path, so the writer's final rename cannot land.
        func blockWrites(to fileName: String) throws {
            let target = storeDirectory.appendingPathComponent(fileName)
            let aside = storeDirectory.appendingPathComponent("\(fileName).aside")
            if FileManager.default.fileExists(atPath: target.path) {
                try FileManager.default.moveItem(at: target, to: aside)
            }
            try FileManager.default.createDirectory(at: target, withIntermediateDirectories: false)
            try Data("x".utf8).write(to: target.appendingPathComponent("occupied"))
        }

        /// Undoes ``blockWrites(to:)``, restoring the original bytes.
        func unblockWrites(to fileName: String) throws {
            let target = storeDirectory.appendingPathComponent(fileName)
            let aside = storeDirectory.appendingPathComponent("\(fileName).aside")
            try FileManager.default.removeItem(at: target)
            if FileManager.default.fileExists(atPath: aside.path) {
                try FileManager.default.moveItem(at: aside, to: target)
            }
        }

        /// Every regular file under the temp base, recursively.
        func filesOnDisk() -> [(URL, Data)] {
            guard let walker = FileManager.default.enumerator(at: base, includingPropertiesForKeys: [.isRegularFileKey]) else {
                return []
            }
            var files: [(URL, Data)] = []
            for case let url as URL in walker {
                let isFile = (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) ?? false
                if isFile, let data = try? Data(contentsOf: url) { files.append((url, data)) }
            }
            return files
        }
    }
}

extension ProfileRuntimeState {
    var accIsFailed: Bool {
        if case .failed = self { return true }
        return false
    }

    var accCleanupSummary: CleanupSummary? {
        if case .cleanupPending(let summary) = self { return summary }
        return nil
    }

    var accIsWaitingForCredentials: Bool {
        if case .waitingForAuthentication(_, .credentials) = self { return true }
        return false
    }
}
