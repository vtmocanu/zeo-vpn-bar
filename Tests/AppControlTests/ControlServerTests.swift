import AppControl
import Darwin
import Foundation
import Testing

/// Answers after a delay, as a main actor busy past the request deadline
/// would.
private final class SlowHandler: ControlRequestHandling, @unchecked Sendable {
    let delay: Duration
    let make: @Sendable () -> ControlAnswer

    init(delay: Duration, _ make: @escaping @Sendable () -> ControlAnswer) {
        self.delay = delay
        self.make = make
    }

    func answer(_ request: ControlRequest, stillWanted: @escaping @Sendable () -> Bool) async -> ControlAnswer {
        try? await Task.sleep(for: delay)
        return make()
    }
}

/// Holds every call until released, recording how many arrived and how many
/// found their connection had already given up.
private final class GatedHandler: ControlRequestHandling, @unchecked Sendable {
    let calls = Locked(0)
    let abandonedSeen = Locked(0)
    let released = Locked(0)
    private let gate = DispatchSemaphore(value: 0)
    private let make: @Sendable () -> ControlAnswer

    init(_ make: @escaping @Sendable () -> ControlAnswer) { self.make = make }

    func answer(_ request: ControlRequest, stillWanted: @escaping @Sendable () -> Bool) async -> ControlAnswer {
        calls.mutate { $0 += 1 }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            DispatchQueue.global().async { [gate] in
                gate.wait()
                continuation.resume()
            }
        }
        if !stillWanted() {
            abandonedSeen.mutate { $0 += 1 }
            return .refusal(ControlError(.timedOut))
        }
        let released = released
        return ControlAnswer(
            frames: Fixture.emptyLogsFrames, follow: ControlFollowQueue(),
            unsubscribe: { released.mutate { $0 += 1 } }
        )
    }

    func releaseAll(_ count: Int) { for _ in 0..<count { gate.signal() } }
}

/// Records follow queues the handler hands out and how many were
/// unsubscribed.
private final class FollowLedger: @unchecked Sendable {
    let queues = Locked<[ControlFollowQueue]>([])
    let unsubscribed = Locked(0)
    let capacity: Int
    let preload: [ControlLogEvent]

    init(capacity: Int = 64, preload: [ControlLogEvent] = []) {
        self.capacity = capacity
        self.preload = preload
    }

    /// Answers follows with a fresh queue, statuses with two profiles.
    func handler() -> FakeHandler {
        FakeHandler { [self] request in
            switch request.operation {
            case .status:
                return ControlAnswer(frames: Fixture.statusFrames([Fixture.profile(1), Fixture.profile(2)]))
            case .connect, .disconnect, .createProfile, .helperInstall, .helperRemove, .helperResume, .quit, .showProfile,
                 .connectTracked, .disconnectAttempt, .quitGuarded, .renameProfile:
                return .refusal(ControlError(.unknownProfile))
            case .logs:
                guard request.follow else { return ControlAnswer(frames: Fixture.emptyLogsFrames) }
                let queue = ControlFollowQueue(capacity: capacity)
                for event in preload { queue.push(event) }
                queues.mutate { $0.append(queue) }
                return ControlAnswer(
                    frames: Fixture.emptyLogsFrames, follow: queue,
                    unsubscribe: { [self] in unsubscribed.mutate { $0 += 1 } }
                )
            }
        }
    }
}

/// A `followLogs` call on its own thread, recording what it received.
private final class Follow: @unchecked Sendable {
    let started = DispatchSemaphore(value: 0)
    let events = Locked<[ControlLogEvent]>([])
    let returned = Locked(false)
    let failure = Locked<ControlClientError?>(nil)
    private var run: BackgroundRun?

    init(_ client: ControlSocketClient, eventSignal: DispatchSemaphore? = nil) {
        let started = started, events = events, returned = returned, failure = failure
        run = BackgroundRun {
            do throws(ControlClientError) {
                try client.followLogs(
                    profile: nil,
                    initial: { _ in started.signal() },
                    event: { event in
                        events.mutate { $0.append(event) }
                        eventSignal?.signal()
                    }
                )
                returned.set(true)
            } catch {
                failure.set(error)
                started.signal()
            }
        }
    }

    func waitStarted() -> Bool { started.wait(timeout: .now() + 5) == .success }
    func waitFinished() -> Bool { run?.wait(seconds: 10) ?? false }
}

@Suite("Control server: chunked answers, refusals, caps and follow lifecycle", .serialized, .offCooperativePool, .timeLimit(.minutes(1)))
struct ControlServerTests {
    @Test("status assembles the begin frame, every profile frame and the end frame")
    func statusAssembles() throws {
        let profiles = (1...3).map(Fixture.profile)
        let running = try RunningServer(handler: FakeHandler { _ in ControlAnswer(frames: Fixture.statusFrames(profiles)) })
        let status = try running.client.status()
        #expect(status == ControlStatus(app: Fixture.app, profiles: profiles))
        #expect(running.stop())
    }

    @Test("status --refresh sends refresh and accepts only an answer marked fresh")
    func freshStatusRequiresFreshAnswer() throws {
        let profiles = [Fixture.profile(1)]
        let freshApp = ControlAppStatus(store: "ready", helperText: "Helper ready", helper: "ready", helperFresh: true)
        let handler = FakeHandler { request in
            let app = request.refresh ? freshApp : Fixture.app
            return ControlAnswer(frames: [.statusBegin(app, profileCount: 1), .profileStatus(profiles[0]), .end(profileCount: 1)])
        }
        let fresh = try RunningServer(handler: handler)
        #expect(try fresh.client.freshStatus() == ControlStatus(app: freshApp, profiles: profiles))
        #expect(try fresh.client.status() == ControlStatus(app: Fixture.app, profiles: profiles))
        #expect(handler.requests.get().map(\.refresh) == [true, false])
        #expect(fresh.stop())

        // An app built before the flag ignores it and answers its last
        // reading: the tool refuses that as a version mismatch.
        let old = try RunningServer(handler: FakeHandler { _ in ControlAnswer(frames: Fixture.statusFrames(profiles)) })
        #expect(throws: ControlClientError.versionMismatch) { try old.client.freshStatus() }
        #expect(old.stop())
    }

    @Test("status --refresh has its own, longer handler deadline; every other request keeps the plain one")
    func freshStatusDeadline() throws {
        let slow = Locked(true)
        let handler = FakeHandler { _ in
            if slow.get() { Thread.sleep(forTimeInterval: 2) }
            return ControlAnswer(frames: Fixture.statusFrames([]))
        }
        var limits = RunningServer.limits(requestTimeout: 1)
        limits.freshStatusTimeoutSeconds = 4
        let running = try RunningServer(handler: handler, limits: limits)
        // A 2 s answer: past the plain deadline, within the refresh one. The
        // fake answers without the fresh mark, so the client reports a
        // version mismatch: proof the answer arrived instead of a timeout.
        #expect(throws: ControlClientError.timedOut) { try running.client.status() }
        #expect(throws: ControlClientError.versionMismatch) { try running.client.freshStatus() }
        #expect(running.stop())

        var tight = RunningServer.limits(requestTimeout: 30)
        tight.freshStatusTimeoutSeconds = 1
        let refreshOnly = try RunningServer(handler: handler, limits: tight)
        #expect(throws: ControlClientError.timedOut) { try refreshOnly.client.freshStatus() }
        // The same 2 s answer to a plain status is within its 30 s deadline.
        #expect(try refreshOnly.client.status().profiles.isEmpty)
        slow.set(false)
        #expect(refreshOnly.stop())
    }

    @Test("the refresh deadline exceeds the plain one, and the tool waits longer than the app")
    func freshStatusDeadlineOrder() {
        #expect(ControlContract.freshStatusAnswerSeconds > ControlContract.requestReadTimeoutSeconds)
        #expect(ControlServer.Limits.standard.freshStatusTimeoutSeconds == ControlContract.freshStatusAnswerSeconds)
        #expect(ControlSocketClient.freshStatusSeconds(10) >= ControlContract.freshStatusAnswerSeconds + 10)
        #expect(ControlSocketClient.freshStatusSeconds(60) == 60)
    }

    @Test("logs assembles its chunks and passes the selector through")
    func logsAssembles() throws {
        let log = ControlProfileLog(id: "p-1", name: "Profile 1", lines: ["a", "b"])
        let handler = FakeHandler { _ in
            ControlAnswer(frames: [.logsBegin(profileCount: 1), .profileLog(log), .end(profileCount: 1)])
        }
        let running = try RunningServer(handler: handler)
        #expect(try running.client.logs(profile: "Profile 1") == ControlLogs(profiles: [log]))
        #expect(handler.requests.get() == [ControlRequest(operation: .logs, profile: "Profile 1")])
    }

    @Test("an end frame whose count differs from the frames sent is a protocolFailure")
    func endCountMismatch() throws {
        let running = try RunningServer(handler: FakeHandler { _ in
            ControlAnswer(frames: Fixture.statusFrames([Fixture.profile(1)], endCount: 2))
        })
        #expect(throws: ControlClientError.protocolFailure) { try running.client.status() }
    }

    @Test("an answer that ends early is a protocolFailure")
    func truncatedAnswer() throws {
        let running = try RunningServer(handler: FakeHandler { _ in
            ControlAnswer(frames: [.statusBegin(Fixture.app, profileCount: 2), .profileStatus(Fixture.profile(1))])
        })
        #expect(throws: ControlClientError.protocolFailure) { try running.client.status() }
    }

    @Test("a raw request with an unknown operation gets an unknownOperation error frame")
    func rawUnknownOperation() throws {
        let handler = FakeHandler { _ in ControlAnswer(frames: []) }
        let running = try RunningServer(handler: handler)
        let fd = try running.connectRaw()
        defer { close(fd) }
        try ControlFrameIO.write(rawBody(#"{"version":1,"operation":"reconnect"}"#), to: fd, deadline: .after(seconds: 2))
        #expect(try readResponse(from: fd) == .error(ControlError(.unknownOperation)))
        #expect(handler.requests.get().isEmpty)
    }

    @Test("a raw request frame over the cap gets requestTooLarge from its length prefix alone")
    func rawOversized() throws {
        let running = try RunningServer(handler: FakeHandler { _ in ControlAnswer(frames: []) })
        let fd = try running.connectRaw()
        defer { close(fd) }
        try writeRaw(lengthPrefix(UInt32(ControlContract.maximumRequestBytes + 1)), to: fd)
        #expect(try readResponse(from: fd) == .error(ControlError(.requestTooLarge)))
    }

    @Test("a raw malformed request gets malformedRequest")
    func rawMalformed() throws {
        let running = try RunningServer(handler: FakeHandler { _ in ControlAnswer(frames: []) })
        let fd = try running.connectRaw()
        defer { close(fd) }
        try ControlFrameIO.write(rawBody("{"), to: fd, deadline: .after(seconds: 2))
        #expect(try readResponse(from: fd) == .error(ControlError(.malformedRequest)))
    }

    @Test("a raw request with another version gets unsupportedVersion; the client maps that to versionMismatch")
    func wrongVersion() throws {
        let running = try RunningServer(handler: FakeHandler { _ in .refusal(ControlError(.unsupportedVersion)) })
        let fd = try running.connectRaw()
        defer { close(fd) }
        try ControlFrameIO.write(rawBody(#"{"version":2,"operation":"status"}"#), to: fd, deadline: .after(seconds: 2))
        #expect(try readResponse(from: fd) == .error(ControlError(.unsupportedVersion)))
        #expect(throws: ControlClientError.versionMismatch) { try running.client.status() }
    }

    @Test("a response frame with another version is versionMismatch at the client")
    func responseVersionMismatch() throws {
        let scratch = try ScratchDirectory()
        let listener = try ControlListener(location: scratch.location)
        defer { listener.close() }
        let fake = BackgroundRun {
            var descriptor = pollfd(fd: listener.fd, events: Int16(POLLIN), revents: 0)
            guard poll(&descriptor, 1, 5000) == 1, let fd = try? listener.accept() else { return }
            defer { close(fd) }
            _ = try? ControlFrameIO.read(from: fd, maximumBytes: 4096, deadline: .after(seconds: 2))
            try? ControlFrameIO.write(
                rawBody(#"{"version":2,"kind":"end","profileCount":0}"#), to: fd, deadline: .after(seconds: 2)
            )
        }
        #expect(throws: ControlClientError.versionMismatch) {
            try ControlSocketClient(location: scratch.location, answerTimeoutSeconds: 5).status()
        }
        #expect(fake.wait(seconds: 5))
    }

    @Test("a connection that sends nothing is timed out while a concurrent status still succeeds")
    func idleConnectionTimedOut() throws {
        let running = try RunningServer(
            handler: FakeHandler { _ in ControlAnswer(frames: Fixture.statusFrames([Fixture.profile(1)])) },
            limits: RunningServer.limits(requestTimeout: 1)
        )
        let idle = try running.connectRaw()
        defer { close(idle) }
        let start = Date()
        #expect(try running.client.status().profiles.count == 1)
        #expect(try readResponse(from: idle, seconds: 4) == .error(ControlError(.timedOut)))
        let elapsed = Date().timeIntervalSince(start)
        #expect(elapsed >= 0.5)
        #expect(elapsed < 3)
        #expect(throws: ControlIOError.closed(atBoundary: true)) {
            try ControlFrameIO.read(from: idle, maximumBytes: 4096, deadline: .after(seconds: 2))
        }
    }

    @Test("with two connections held, a third gets a busy frame and the client reports busy")
    func connectionCap() throws {
        let running = try RunningServer(
            handler: FakeHandler { _ in ControlAnswer(frames: Fixture.statusFrames([])) },
            limits: RunningServer.limits(connections: 2, followers: 1, requestTimeout: 30)
        )
        let held = try [running.connectRaw(), running.connectRaw()]
        defer { close(held[1]) }  // held[0] is hung up below
        #expect(eventually { running.server.activeConnections == 2 })

        let third = try running.connectRaw()
        defer { close(third) }
        #expect(try readResponse(from: third) == .error(ControlError(.busy)))
        // Whether the server's busy close lands before or after the client's
        // request write, the client must surface busy, never protocolFailure.
        for attempt in 0..<20 {
            #expect(throws: ControlClientError.busy, "attempt \(attempt)") { try running.client.status() }
            #expect(throws: ControlClientError.busy, "attempt \(attempt)") {
                try running.client.followLogs(profile: nil, initial: { _ in }, event: { _ in })
            }
        }
        #expect(running.server.activeConnections == 2)

        // Releasing a slot lets a request through again.
        hangUp(held[0])
        #expect(eventually { running.server.activeConnections == 1 })
        _ = try running.client.status()
    }

    @Test("over the cap, a request written after the server closed fails as closed, yet the busy frame is still readable")
    func busyFrameSurvivesLateWrite() throws {
        let running = try RunningServer(
            handler: FakeHandler { _ in ControlAnswer(frames: Fixture.statusFrames([])) },
            limits: RunningServer.limits(connections: 1, followers: 1, requestTimeout: 30)
        )
        let held = try running.connectRaw()
        defer { close(held) }
        #expect(eventually { running.server.activeConnections == 1 })

        let late = try running.connectRaw()
        defer { close(late) }
        // Wait until the server has written its refusal and hung up.
        var descriptor = pollfd(fd: late, events: Int16(POLLIN), revents: 0)
        #expect(eventually { poll(&descriptor, 1, 0) == 1 && descriptor.revents & Int16(POLLHUP) != 0 })
        let body = try ControlCodec.encode(ControlRequest(operation: .status))
        #expect(throws: ControlIOError.closed(atBoundary: false)) {
            try ControlFrameIO.write(body, to: late, deadline: .after(seconds: 1))
        }
        #expect(try readResponse(from: late) == .error(ControlError(.busy)))
    }

    @Test("with one follower allowed, a second follow is busy while status still works")
    func followerCap() throws {
        let ledger = FollowLedger()
        let running = try RunningServer(handler: ledger.handler(), limits: RunningServer.limits(followers: 1))
        let first = Follow(running.client)
        #expect(first.waitStarted())

        #expect(throws: ControlClientError.busy) {
            try running.client.followLogs(profile: nil, initial: { _ in }, event: { _ in })
        }
        #expect(try running.client.status().profiles.count == 2)

        #expect(running.stop())
        #expect(first.waitFinished())
    }

    @Test("a follow queue overflow drops the oldest frames and the next frame says exactly how many")
    func followOverflow() throws {
        let preload = (0..<10).map { Fixture.event("e\($0)") }
        let ledger = FollowLedger(capacity: 4, preload: preload)
        let running = try RunningServer(handler: ledger.handler())
        let received = DispatchSemaphore(value: 0)
        let follow = Follow(running.client, eventSignal: received)
        #expect(follow.waitStarted())
        for _ in 0..<4 { #expect(received.wait(timeout: .now() + 5) == .success) }

        let events = follow.events.get()
        #expect(events.map(\.lines) == [["e6"], ["e7"], ["e8"], ["e9"]])
        #expect(events.map(\.droppedFrames) == [6, 0, 0, 0])
        #expect(running.stop())
        #expect(follow.waitFinished())
    }

    @Test("a follower that never reads does not stop other clients, and is dropped at the write deadline")
    func slowReader() throws {
        let ledger = FollowLedger()
        let running = try RunningServer(handler: ledger.handler(), limits: RunningServer.limits(writeTimeout: 1))
        let follower = try running.connectRaw()
        defer { close(follower) }
        try ControlFrameIO.write(
            ControlCodec.encode(ControlRequest(operation: .logs, follow: true)), to: follower, deadline: .after(seconds: 2)
        )
        #expect(eventually { ledger.queues.get().count == 1 })
        let queue = try #require(ledger.queues.get().first)
        // Far more than the socket buffers hold, so the server's write stalls.
        let bigLine = String(repeating: "x", count: 64 * 1024)
        for index in 0..<32 { queue.push(ControlLogEvent(id: "p-1", name: "Profile 1", lines: [bigLine, "\(index)"])) }

        for _ in 0..<3 { #expect(try running.client.status().profiles.count == 2) }
        // The stalled write hits its deadline and the follow ends.
        #expect(eventually(seconds: 10) { running.server.activeConnections == 0 })
        #expect(ledger.unsubscribed.get() == 1)
    }

    @Test("stop ends an active follow cleanly and reports every connection drained")
    func stopEndsFollow() throws {
        let ledger = FollowLedger()
        let running = try RunningServer(handler: ledger.handler())
        let follow = Follow(running.client)
        #expect(follow.waitStarted())
        #expect(running.server.activeConnections == 1)

        #expect(running.stop())
        #expect(follow.waitFinished())
        #expect(follow.failure.get() == nil)
        #expect(follow.returned.get())
        #expect(ledger.unsubscribed.get() == 1)
        #expect(throws: ControlClientError.appNotRunning) { try running.client.status() }
    }

    @Test("a follower that hangs up releases its connection and is unsubscribed")
    func followerHangUp() throws {
        let ledger = FollowLedger()
        let running = try RunningServer(handler: ledger.handler())
        let fd = try running.connectRaw()
        try ControlFrameIO.write(
            ControlCodec.encode(ControlRequest(operation: .logs, follow: true)), to: fd, deadline: .after(seconds: 2)
        )
        #expect(try readResponse(from: fd) == .logsBegin(profileCount: 0))
        #expect(try readResponse(from: fd) == .end(profileCount: 0))
        #expect(running.server.activeConnections == 1)
        hangUp(fd)

        #expect(eventually { running.server.activeConnections == 0 })
        #expect(eventually { ledger.unsubscribed.get() == 1 })
    }

    // MARK: Review round 1

    @Test("a zero-timeout stop with a connection pending returns at once; the accept thread then closes the endpoint")
    func zeroTimeoutStopWithPendingConnection() throws {
        let running = try RunningServer(
            handler: FakeHandler { _ in ControlAnswer(frames: Fixture.statusFrames([])) },
            limits: RunningServer.limits(requestTimeout: 1)
        )
        let pending = try running.connectRaw()
        defer { close(pending) }
        #expect(eventually { running.server.activeConnections == 1 })
        let start = Date()
        _ = running.server.stop(timeout: 0)
        #expect(Date().timeIntervalSince(start) < 0.5)
        var status = stat()
        #expect(eventually { lstat(running.location.socketPath, &status) != 0 && errno == ENOENT })
        #expect(throws: ControlClientError.appNotRunning) { try running.client.status() }
        // The pending connection ends at its own request deadline.
        #expect(eventually { running.server.activeConnections == 0 })
        #expect(running.server.stop(timeout: 1))
    }

    @Test("a stop that waits for followers only sends each follower its followEnd frame")
    func stopForFollowersEndsThemInOrder() throws {
        let ledger = FollowLedger()
        let running = try RunningServer(handler: ledger.handler())
        let follow = Follow(running.client)
        #expect(follow.waitStarted())
        #expect(running.server.stop(timeout: 5, waitingFor: .followers))
        #expect(follow.waitFinished())
        #expect(follow.failure.get() == nil)
        #expect(follow.returned.get())
    }

    @Test("a follow whose connection closes without followEnd is a protocolFailure, not a clean end")
    func followClosedWithoutEndFails() throws {
        let scratch = try ScratchDirectory()
        let listener = try ControlListener(location: scratch.location)
        defer { listener.close() }
        let fake = BackgroundRun {
            var descriptor = pollfd(fd: listener.fd, events: Int16(POLLIN), revents: 0)
            guard poll(&descriptor, 1, 5000) == 1, let fd = try? listener.accept() else { return }
            defer { hangUp(fd) }
            _ = try? ControlFrameIO.read(from: fd, maximumBytes: 4096, deadline: .after(seconds: 2))
            for frame in Fixture.emptyLogsFrames {
                if let body = try? ControlCodec.encode(frame) {
                    try? ControlFrameIO.write(body, to: fd, deadline: .after(seconds: 2))
                }
            }
        }
        var started = false
        #expect(throws: ControlClientError.protocolFailure) {
            try ControlSocketClient(location: scratch.location, answerTimeoutSeconds: 5)
                .followLogs(profile: nil, initial: { _ in started = true }, event: { _ in })
        }
        #expect(started)
        #expect(fake.wait(seconds: 5))
    }

    @Test("a handler slower than the request deadline costs a timeout; its late follow answer is finished and unsubscribed")
    func lateHandlerAnswerIsReleased() throws {
        let unsubscribed = Locked(0)
        let queue = ControlFollowQueue()
        let handler = SlowHandler(delay: .milliseconds(2_500)) {
            ControlAnswer(frames: Fixture.emptyLogsFrames, follow: queue, unsubscribe: { unsubscribed.mutate { $0 += 1 } })
        }
        let running = try RunningServer(handler: handler, limits: RunningServer.limits(requestTimeout: 1))
        let start = Date()
        #expect(throws: ControlClientError.timedOut) {
            try running.client.followLogs(profile: nil, initial: { _ in }, event: { _ in })
        }
        #expect(Date().timeIntervalSince(start) < 2.4)
        #expect(eventually { running.server.activeConnections == 0 })
        #expect(eventually(seconds: 6) { unsubscribed.get() == 1 })
        #expect(queue.next(timeout: 0) == .finished)
    }

    // MARK: Review round 2

    @Test("a stalled handler cannot accumulate calls: outstanding calls stay within the cap and abandoned ones register nothing")
    func stalledHandlerIsBounded() throws {
        let handler = GatedHandler { ControlAnswer(frames: Fixture.emptyLogsFrames) }
        let running = try RunningServer(handler: handler, limits: RunningServer.limits(connections: 2, followers: 1, requestTimeout: 1))
        let outcomes = Locked<[ControlClientError]>([])
        let client = running.client
        // Two rounds of requests, each past the deadline while every call is
        // still held.
        for _ in 0..<2 {
            let runs = (0..<4).map { _ in
                BackgroundRun {
                    do throws(ControlClientError) { _ = try client.logs(profile: nil) }
                    catch { outcomes.mutate { $0.append(error) } }
                }
            }
            for run in runs { #expect(run.wait(seconds: 10)) }
        }
        #expect(handler.calls.get() <= 2)
        #expect(running.server.pendingHandlerCalls <= 2)
        #expect(outcomes.get().count == 8)
        #expect(outcomes.get().allSatisfy { $0 == .timedOut || $0 == .busy })
        #expect(outcomes.get().contains(.busy))

        handler.releaseAll(8)
        #expect(eventually { running.server.pendingHandlerCalls == 0 })
        #expect(handler.abandonedSeen.get() == handler.calls.get())
        #expect(handler.released.get() == 0)
    }
}
