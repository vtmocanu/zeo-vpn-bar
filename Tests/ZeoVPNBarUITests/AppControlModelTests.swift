import AppControl
import Foundation
import PrivilegedIPC
@testable import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #8: the control answers come from the model's own mirrors and wording.
@Suite("App control: model answers", .timeLimit(.minutes(1)))
@MainActor
struct AppControlModelTests {
    static func profiles(_ answer: ControlAnswer) -> [ControlProfileStatus] {
        answer.frames.compactMap { if case .profileStatus(let p) = $0 { p } else { nil } }
    }

    static func logs(_ answer: ControlAnswer) -> [ControlProfileLog] {
        answer.frames.compactMap { if case .profileLog(let l) = $0 { l } else { nil } }
    }

    static func line(_ text: String) -> EngineDiagnosticLine { EngineDiagnosticLine(rawValue: text)! }

    /// Brings one profile's attempt up through the fake engine.
    static func connect(_ h: M8UIHarness, _ profile: VPNProfile) async throws -> (AttemptID, M8EngineSession) {
        await h.model.connect(profile.id)
        let id = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(id) != nil })
        let session = try #require(h.engine.session(id))
        session.emit(.authenticated)
        session.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        session.emit(.metadataReceived(try ConnectionDetailsUITests.metadata()))
        #expect(await h.wait(profile.id, for: .connected(id)))
        #expect(await eventually { h.model.connectionDetails[profile.id]?.metadata != nil })
        return (id, session)
    }

    @Test("status is chunked from one snapshot, with machine tokens, the menu's wording and the details rows")
    func statusFramesAndWording() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        _ = try await Self.connect(h, a)

        let answer = h.model.controlAnswer(ControlRequest(operation: .status))
        guard case .statusBegin(let app, let count)? = answer.frames.first,
              case .end(let ended)? = answer.frames.last else {
            Issue.record("status answer is not begin ... end: \(answer.frames)")
            return
        }
        #expect(count == 2 && ended == 2 && answer.frames.count == 4)
        #expect(app.store == "ready")
        #expect(app.helperText == h.model.helperStatus.summary)
        let statuses = Self.profiles(answer)
        #expect(statuses.map(\.name) == ["Profile A", "Profile B"])
        #expect(statuses[0].state == "connected")
        #expect(statuses[0].stateText == RuntimeText.state(h.model.runtimeStates[a.id]!))
        let connection = try #require(statuses[0].connection)
        #expect(connection.interface == "utun256")
        #expect(connection.settings.contains { $0.group == "host" && $0.id == "ipv4" && $0.values == ["192.0.2.20/32"] })
        #expect(connection.settings.contains { $0.group == "received" && $0.id == "dns" && $0.values == ["192.0.2.53", "2001:db8::53"] })
        #expect(connection.settingsOverflow)
        #expect(statuses[1].state == "disconnected")
        #expect(statuses[1].connection == nil)
        #expect(statuses[1].failureCause == nil)
        #expect(answer.follow == nil)
        await h.model.disconnect(a.id)
    }

    @Test("a failed profile reports its cause token and the menu's failure text")
    func failedCause() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        await h.model.connect(a.id)
        let id = try #require(await h.model.coordinator.state(of: a.id).attemptID)
        #expect(await eventually { h.engine.session(id) != nil })
        try #require(h.engine.session(id)).emit(.failed(.gatewayUnreachable))
        #expect(await h.wait(a.id, for: .failed(.gatewayUnreachable)))
        let status = try #require(Self.profiles(h.model.controlAnswer(ControlRequest(operation: .status))).first)
        #expect(status.state == "failed")
        #expect(status.failureCause == "gatewayUnreachable")
        #expect(status.stateText == "Failed: the gateway could not be reached")
    }

    @Test("a profile is selected by exact ID or by a unique exact name; unknown and ambiguous names are refused")
    func profileSelection() async throws {
        let a = try UIFixtures.profile("Profile A")
        let twin1 = try UIFixtures.profile("Twin")
        let twin2 = try UIFixtures.profile("Twin")
        let h = try await M8UIHarness.make(profiles: [a, twin1, twin2])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        #expect(Self.logs(h.model.controlAnswer(ControlRequest(operation: .logs, profile: "Profile A"))).map(\.id) == [a.id.rawValue])
        #expect(Self.logs(h.model.controlAnswer(ControlRequest(operation: .logs, profile: twin2.id.rawValue))).map(\.id) == [twin2.id.rawValue])
        #expect(h.model.controlAnswer(ControlRequest(operation: .logs, profile: "profile a")).frames == [.error(ControlError(.unknownProfile))])
        let ambiguous = h.model.controlAnswer(ControlRequest(operation: .logs, profile: "Twin")).frames
        #expect(ambiguous == [.error(ControlError(.ambiguousProfile, candidates: [twin1.id.rawValue, twin2.id.rawValue]))])
        #expect(Self.logs(h.model.controlAnswer(ControlRequest(operation: .logs))).count == 3)
    }

    @Test("requests before the store has loaded are refused as not ready")
    func notReadyWhileLoading() async throws {
        let h = try await M8UIHarness.make(profiles: [try UIFixtures.profile("Profile A")])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        h.model.storeStatus = .loading
        #expect(h.model.controlAnswer(ControlRequest(operation: .status)).frames == [.error(ControlError(.notReady))])
    }

    @Test("logs returns the details view's retained window")
    func logsWindow() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (_, session) = try await Self.connect(h, a)
        session.emit(.diagnosticsUpdated(EngineDiagnostics((1...20).map { Self.line("line \($0)") })))
        #expect(await eventually { h.model.connectionDetails[a.id]?.diagnostics.count == 16 })
        let log = try #require(Self.logs(h.model.controlAnswer(ControlRequest(operation: .logs, profile: "Profile A"))).first)
        #expect(log.lines == (5...20).map { "line \($0)" })
        #expect(log.lines == ConnectionDetailsDisplay(h.model.connectionDetails[a.id]!).diagnostics.map(\.value))
        await h.model.disconnect(a.id)
    }

    @Test("a follower gets new lines in order, the last line before teardown, then the attempt change, and stops after unsubscribing")
    func followDeliversLastLineBeforeTeardown() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (attempt, session) = try await Self.connect(h, a)
        let first = EngineDiagnostics(localAppended: 1, localWindow: [Self.line("first")], helperWindow: [])
        session.emit(.diagnosticsUpdated(first))
        #expect(await eventually { h.model.connectionDetails[a.id]?.diagnostics.count == 1 })

        let answer = h.model.controlAnswer(ControlRequest(operation: .logs, profile: a.id.rawValue, follow: true))
        #expect(Self.logs(answer).first?.lines == ["first"])
        let queue = try #require(answer.follow)

        // The same window with a higher count: a repeated line, still new.
        session.emit(.diagnosticsUpdated(EngineDiagnostics(localAppended: 2, localWindow: [Self.line("first"), Self.line("first")], helperWindow: [])))
        session.emit(.diagnosticsUpdated(EngineDiagnostics(localAppended: 3, localWindow: [Self.line("first"), Self.line("first"), Self.line("last")], helperWindow: [])))
        session.emit(.failed(.engineCrashed))
        #expect(await h.wait(a.id, for: .failed(.engineCrashed)))

        var events: [ControlLogEvent] = []
        while case .event(let event) = queue.next(timeout: 5) {
            events.append(event)
            if event.attemptEnded { break }
        }
        #expect(events.map(\.lines) == [["first"], ["last"], []])
        #expect(events.last?.attemptEnded == true)
        #expect(events.last?.attemptStarted == false)
        #expect(events.allSatisfy { $0.id == a.id.rawValue && $0.name == "Profile A" })
        _ = attempt

        answer.unsubscribe?()
        #expect(await eventually { h.model.controlFollows.isEmpty })
    }

    @Test("an all-profile follow drops the cursor of a profile that left the catalog")
    func followPrunesRemovedProfiles() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let answer = h.model.controlAnswer(ControlRequest(operation: .logs, follow: true))
        let registration = try #require(h.model.controlFollows.values.first)
        #expect(Set(registration.followers.keys) == [a.id, b.id])
        h.model.profiles = [a]
        h.model.notifyControlFollowers(a.id, .empty)
        #expect(Set(registration.followers.keys) == [a.id])
        answer.unsubscribe?()
    }

    @Test("the control channel's profile-count bound is the catalog's limit")
    func profileBoundMatchesCatalog() {
        #expect(ControlContract.maximumProfiles == VPNProfileContract.maximumProfiles)
    }

    @Test("quit ends an established follower with its queued line and followEnd within budget, while a follow request parked on the main actor is not waited for")
    func quitDrainsEstablishedFollowersOnly() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (_, session) = try await Self.connect(h, a)
        let base = try ShortTemporaryDirectory()
        defer { base.remove() }
        let location = ControlEndpointLocation(directory: base.path + "/ep")
        // What `AppControlEndpoint.open` builds, with the app's own handler
        // behind a wrapper that counts each request as it enters.
        let handler = EnteringHandler(AppControlHandler(model: h.model))
        let server = ControlServer(listener: try ControlListener(location: location), handler: handler)
        try server.start()
        let endpoint = AppControlEndpoint(server: server)

        // Its answer needs a turn on the main actor, which can take over 5 s in
        // a full sanitizer run. This limit guards the set-up only.
        let established = QuitFollower(location: location, answerTimeoutSeconds: 30)
        #expect(await eventually { established.started.get() && h.model.controlFollows.count == 1 })
        #expect(handler.entered.get() == 1)
        session.emit(.diagnosticsUpdated(EngineDiagnostics(localAppended: 1, localWindow: [Self.line("queued before quit")], helperWindow: [])))
        #expect(await eventually { established.lines.get() == ["queued before quit"] })

        // From here the main actor is held, as applicationWillTerminate holds
        // it: the second request reaches the server and waits for this actor.
        // While it is held, this test asserts that:
        // 1. the parked request entered the app's handler before quit;
        // 2. quit (finishControlFollows, then stop) returns within 1 s, so it
        //    does not wait for the parked request;
        // 3. the parked request is still unanswered when quit returns;
        // 4. the established follower ends with followEnd (.ended);
        // 5. no follow is registered: the parked request never ran;
        // 6. the parked client ends without a follow (not .ended).
        // The hold must last until the parked client gives up: its handler is
        // the app's own and awaits this actor, so releasing it earlier would
        // let it register a follow after quit, which a real quit never allows
        // because the process exits. Its 3 s answer timeout bounds the hold
        // and leaves room for the request to arrive under a loaded TSan run.
        let parked = QuitFollower(location: location, answerTimeoutSeconds: 3)
        // Blocks the main actor deliberately, as quit does, until the parked
        // request has entered the handler.
        let arrival = Date(timeIntervalSinceNow: 10)
        while handler.entered.get() < 2, Date() < arrival { usleep(1_000) }
        try #require(handler.entered.get() == 2, "the parked request reached the app's handler before quit")
        let start = Date()
        h.model.finishControlFollows()
        endpoint.stop()
        let elapsed = Date().timeIntervalSince(start)
        #expect(elapsed < 1.0)
        #expect(parked.outcome.get() == .running, "quit returned while the parked request was still waiting")
        #expect(established.wait(seconds: 5))
        #expect(established.outcome.get() == .ended)
        #expect(h.model.controlFollows.isEmpty, "the parked request ran on the main actor during quit")
        #expect(parked.wait(seconds: 10))
        #expect(parked.outcome.get() != .ended)
    }

    @Test("the production endpoint serves status from the model over a real socket")
    func endpointServesTheModel() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let base = try ShortTemporaryDirectory()
        defer { base.remove() }
        let location = ControlEndpointLocation(directory: base.path + "/ep")
        let endpoint = try AppControlEndpoint.open(model: h.model, location: location).get()
        defer { endpoint.stop() }
        let status = try await Task.detached { try ControlSocketClient(location: location).status() }.value
        #expect(status.profiles.map(\.name) == ["Profile A"])
        #expect(status.profiles.first?.state == "disconnected")
        #expect(throws: AppControlEndpoint.UnavailableError(reason: .socket(.alreadyServed))) {
            try AppControlEndpoint.open(model: h.model, location: location).get()
        }
    }
}

/// A short directory under /tmp: Unix socket paths must fit in 104 bytes,
/// which the default temporary directory does not leave room for.
struct ShortTemporaryDirectory {
    let path: String

    init() throws {
        var template = Array("/tmp/zc-XXXXXX".utf8CString)
        guard let made = mkdtemp(&template) else { throw CocoaError(.fileWriteUnknown) }
        path = String(cString: made)
    }

    func remove() { try? FileManager.default.removeItem(atPath: path) }
}

/// The app's own control handler, counting each request as it enters and
/// before that handler awaits the main actor.
final class EnteringHandler: ControlRequestHandling, @unchecked Sendable {
    let inner: AppControlHandler
    let entered = LockedValue(0)

    init(_ inner: AppControlHandler) { self.inner = inner }

    func answer(_ request: ControlRequest, stillWanted: @escaping @Sendable () -> Bool) async -> ControlAnswer {
        entered.mutate { $0 += 1 }
        return await inner.answer(request, stillWanted: stillWanted)
    }
}

/// A `logs --follow` client on its own thread, recording what it saw.
final class QuitFollower: @unchecked Sendable {
    enum Outcome: Equatable { case running, ended, failed(ControlClientError) }

    let started = LockedValue(false)
    let lines = LockedValue<[String]>([])
    let outcome = LockedValue(Outcome.running)
    private let done = DispatchSemaphore(value: 0)

    init(location: ControlEndpointLocation, answerTimeoutSeconds: Int) {
        let started = started, lines = lines, outcome = outcome, done = done
        Thread.detachNewThread {
            do throws(ControlClientError) {
                try ControlSocketClient(location: location, answerTimeoutSeconds: answerTimeoutSeconds).followLogs(
                    profile: nil,
                    initial: { _ in started.set(true) },
                    event: { event in lines.mutate { $0 += event.lines } }
                )
                outcome.set(.ended)
            } catch {
                outcome.set(.failed(error))
            }
            done.signal()
        }
    }

    func wait(seconds: Double) -> Bool { done.wait(timeout: .now() + seconds) == .success }
}

final class LockedValue<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value
    init(_ value: Value) { self.value = value }
    func get() -> Value { lock.withLock { value } }
    func set(_ newValue: Value) { lock.withLock { value = newValue } }
    func mutate(_ body: (inout Value) -> Void) { lock.withLock { body(&value) } }
}
