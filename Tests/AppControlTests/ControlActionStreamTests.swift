import AppControl
import Darwin
import Foundation
import Testing

private func state(_ index: Int, inputRequest: String? = nil) -> ControlStateEvent {
    ControlStateEvent(
        id: "p-1", name: "Profile 1", state: "s\(index)", stateText: "State \(index)", inputRequest: inputRequest
    )
}

private func result(_ outcome: ControlActionOutcome = .reached, _ index: Int = 99) -> ControlActionResult {
    ControlActionResult(outcome: outcome, state: state(index))
}

@Suite("Control follow queue: action state frames and the held final result", .timeLimit(.minutes(1)))
struct ControlActionQueueTests {
    @Test("an overflowing action stream keeps the newest states with the dropped count, then the result, then finished")
    func overflowKeepsResult() {
        let queue = ControlFollowQueue(capacity: 2)
        for index in 0..<10 { queue.push(frame: .stateEvent(state(index))) }
        queue.finish(with: .actionResult(result()))
        let eighth = ControlStateEvent(
            id: "p-1", name: "Profile 1", state: "s8", stateText: "State 8", droppedFrames: 8
        )
        #expect(queue.next(timeout: 1) == .frame(.stateEvent(eighth)))
        #expect(queue.next(timeout: 1) == .frame(.stateEvent(state(9))))
        #expect(queue.next(timeout: 1) == .frame(.actionResult(result())))
        #expect(queue.next(timeout: 1) == .finished)
        #expect(queue.next(timeout: 1) == .finished)
    }

    @Test("finish(with:) after finish() is ignored: the stream just ends")
    func finishWithAfterFinishIgnored() {
        let queue = ControlFollowQueue(capacity: 4)
        queue.push(frame: .stateEvent(state(1)))
        queue.finish()
        queue.finish(with: .actionResult(result()))
        #expect(queue.next(timeout: 1) == .frame(.stateEvent(state(1))))
        #expect(queue.next(timeout: 1) == .finished)
    }

    @Test("a second finish(with:) and later pushes are ignored: only the first result is delivered")
    func firstResultWins() {
        let queue = ControlFollowQueue(capacity: 4)
        queue.finish(with: .actionResult(result(.reached)))
        queue.finish(with: .actionResult(result(.failed)))
        queue.push(frame: .stateEvent(state(5)))
        #expect(queue.next(timeout: 1) == .frame(.actionResult(result(.reached))))
        #expect(queue.next(timeout: 1) == .finished)
    }

    @Test("finish(with:) wakes a waiting reader with the result")
    func finishWithWakesReader() {
        let queue = ControlFollowQueue(capacity: 4)
        let next = Locked<ControlFollowQueue.Next?>(nil)
        let run = BackgroundRun { next.set(queue.next(timeout: 30)) }
        usleep(50_000)
        queue.finish(with: .actionResult(result()))
        #expect(run.wait(seconds: 5))
        #expect(next.get() == .frame(.actionResult(result())))
    }
}

/// One `client.action` call on a background thread, recording each progress
/// state and how the call ended.
private final class ActionRun: @unchecked Sendable {
    let progress = Locked<[ControlStateEvent]>([])
    let outcome = Locked<Result<ControlActionResult, ControlClientError>?>(nil)
    private var run: BackgroundRun?

    init(_ client: ControlSocketClient, _ operation: ControlRequest.Operation = .connect, profile: String = "Profile 1") {
        let progress = progress
        let outcome = outcome
        run = BackgroundRun {
            do throws(ControlClientError) {
                let value = try client.action(operation, profile: profile) { state in progress.mutate { $0.append(state) } }
                outcome.set(.success(value))
            } catch {
                outcome.set(.failure(error))
            }
        }
    }

    /// Generous: returns as soon as the states arrive, and a TSan run under heavy
    /// machine load once took over 20 s to deliver the first one.
    func waitForProgress(_ count: Int) -> Bool { eventually(seconds: 30) { progress.get().count >= count } }
    func waitFinished(seconds: Double = 10) -> Bool { run?.wait(seconds: seconds) ?? false }
}

/// Answers connect and disconnect with an action-begin frame and a queue the
/// test drives; logs follows get an empty snapshot and their own queue;
/// status gets two profiles; quit is accepted and then calls `terminate`, as
/// the app's handler does once the answer is written.
private final class ActionLedger: @unchecked Sendable {
    let begin = state(0)
    let queues = Locked<[ControlFollowQueue]>([])
    let terminate = Locked<@Sendable () -> Void>({})

    func handler() -> FakeHandler {
        FakeHandler { [self] request in
            switch request.operation {
            case .status:
                return ControlAnswer(frames: Fixture.statusFrames([Fixture.profile(1), Fixture.profile(2)]))
            case .logs:
                let queue = ControlFollowQueue()
                queues.mutate { $0.append(queue) }
                return ControlAnswer(frames: Fixture.emptyLogsFrames, follow: request.follow ? queue : nil)
            case .connect, .disconnect:
                let queue = ControlFollowQueue()
                queues.mutate { $0.append(queue) }
                return ControlAnswer(frames: [.actionBegin(begin)], follow: queue)
            case .quit:
                return ControlAnswer(frames: [.quitAccepted], unsubscribe: { [self] in terminate.get()() })
            case .createProfile, .helperInstall, .helperRemove, .helperResume, .showProfile,
                 .connectTracked, .disconnectAttempt, .quitGuarded, .renameProfile:
                return .refusal(ControlError(.malformedRequest))
            }
        }
    }

    func onlyQueue() throws -> ControlFollowQueue {
        let all = queues.get()
        try #require(all.count == 1)
        return all[0]
    }

    func finishAll() { queues.get().forEach { $0.finish() } }
}

/// Serialized like the server suite: each test blocks its thread, a
/// cooperative-pool one, until the server's handler task answers, and that
/// task needs a pool thread too. Run in parallel, these tests could hold
/// enough of the pool to starve every handler until the waits time out.
@Suite("Control action end to end: client and server over the socket", .serialized, .offCooperativePool, .timeLimit(.minutes(1)))
struct ControlActionEndToEndTests {
    @Test("action reports the begin state, then each state in order, then returns the result")
    func actionStreamsInOrder() throws {
        let ledger = ActionLedger()
        let handler = ledger.handler()
        let running = try RunningServer(handler: handler)
        let action = ActionRun(running.client, .disconnect, profile: "Profile A")
        #expect(action.waitForProgress(1))
        let queue = try ledger.onlyQueue()
        let pusher = BackgroundRun {
            for index in 1...3 { queue.push(frame: .stateEvent(state(index))) }
            queue.finish(with: .actionResult(result(.reached, 3)))
        }
        #expect(pusher.wait(seconds: 5))
        #expect(action.waitFinished())
        #expect(action.outcome.get() == .success(result(.reached, 3)))
        #expect(action.progress.get() == [state(0), state(1), state(2), state(3)])
        #expect(handler.requests.get() == [ControlRequest(operation: .disconnect, profile: "Profile A")])
    }

    @Test("a stream that ends with followEnd before any result is appStoppedFirst")
    func followEndBeforeResult() throws {
        let ledger = ActionLedger()
        let running = try RunningServer(handler: ledger.handler())
        let action = ActionRun(running.client)
        #expect(action.waitForProgress(1))
        let queue = try ledger.onlyQueue()
        queue.push(frame: .stateEvent(state(1)))
        queue.finish()
        #expect(action.waitFinished())
        #expect(action.outcome.get() == .failure(.appStoppedFirst))
        #expect(action.progress.get() == [state(0), state(1)])
    }

    @Test("an app quit (server stop) while an action waits is appStoppedFirst")
    func stopWhileWaiting() throws {
        let ledger = ActionLedger()
        let running = try RunningServer(handler: ledger.handler())
        let action = ActionRun(running.client)
        #expect(action.waitForProgress(1))
        #expect(running.server.stop(timeout: 5, waitingFor: .followers))
        #expect(action.waitFinished())
        #expect(action.outcome.get() == .failure(.appStoppedFirst))
    }

    @Test("quit over the socket: answered first, then the stub terminator ends a waiting connect (appStoppedFirst) and a follow (ended), and quit returns once the process is gone")
    func quitEndsWaitersAndReturns() throws {
        let ledger = ActionLedger()
        let running = try RunningServer(handler: ledger.handler())
        let action = ActionRun(running.client)
        #expect(action.waitForProgress(1))
        let followEnded = Locked<Result<Bool, ControlClientError>?>(nil)
        let client = running.client, location = running.location
        let follow = BackgroundRun {
            do throws(ControlClientError) {
                try client.followLogs(profile: nil, initial: { _ in }, event: { _ in })
                followEnded.set(.success(true))
            } catch {
                followEnded.set(.failure(error))
            }
        }
        #expect(eventually(seconds: 30) { ledger.queues.get().count == 2 })

        let exit = StubProcessExit()
        let shutdown = Locked<BackgroundRun?>(nil)
        let server = running.server
        // What quitting does to the channel: the model ends its streams, then
        // the endpoint stops. On its own thread, as the app's terminate runs
        // after the quit connection's answer, never inside it.
        ledger.terminate.set {
            exit.answered.set(true)
            shutdown.set(BackgroundRun {
                ledger.finishAll()
                _ = server.stop(timeout: 5, waitingFor: .followers)
                exit.exited.signal()
            })
        }
        let quitResult = Locked<Result<Bool, ControlClientError>?>(nil)
        let quit = BackgroundRun {
            do throws(ControlClientError) {
                try ControlSocketClient(location: location, answerTimeoutSeconds: 30, exitWatcher: exit)
                    .quit(deadline: .after(seconds: 30))
                quitResult.set(.success(true))
            } catch {
                quitResult.set(.failure(error))
            }
        }
        #expect(quit.wait(seconds: 30))
        #expect(quitResult.get() == .success(true))
        #expect(exit.watched.get() == [getpid()], "the watched process is the endpoint's peer")
        #expect(exit.answered.get())
        #expect(action.waitFinished())
        #expect(action.outcome.get() == .failure(.appStoppedFirst))
        #expect(follow.wait(seconds: 10))
        #expect(followEnded.get() == .success(true))
    }

    @Test("a second quit while the first is pending is answered the same way")
    func secondQuitJoins() throws {
        let ledger = ActionLedger()
        let running = try RunningServer(handler: ledger.handler())
        let exit = StubProcessExit()
        exit.exited.signal()
        exit.exited.signal()
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: exit)
        try client.quit(deadline: .after(seconds: 30))
        try client.quit(deadline: .after(seconds: 30))
        #expect(exit.watched.get().count == 2)
    }

    @Test("quit against an app that never exits times out after the answer")
    func quitTimesOut() throws {
        let ledger = ActionLedger()
        let running = try RunningServer(handler: ledger.handler())
        let exit = StubProcessExit()
        exit.neverExits = true
        #expect(throws: ControlClientError.timedOut) {
            try ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: exit)
                .quit(deadline: .after(seconds: 30))
        }
        #expect(exit.watched.get() == [getpid()])
    }

    @Test("a connection closed after actionBegin and before any result is a protocolFailure")
    func closedBeforeResult() throws {
        let scratch = try ScratchDirectory()
        let listener = try ControlListener(location: scratch.location)
        defer { listener.close() }
        let begin = state(0)
        let fake = BackgroundRun {
            var descriptor = pollfd(fd: listener.fd, events: Int16(POLLIN), revents: 0)
            guard poll(&descriptor, 1, 5000) == 1, let fd = try? listener.accept() else { return }
            defer { hangUp(fd) }
            _ = try? ControlFrameIO.read(from: fd, maximumBytes: 4096, deadline: .after(seconds: 2))
            for frame: ControlResponse in [.actionBegin(begin), .stateEvent(state(1))] {
                if let body = try? ControlCodec.encode(frame) {
                    try? ControlFrameIO.write(body, to: fd, deadline: .after(seconds: 2))
                }
            }
        }
        var seen: [ControlStateEvent] = []
        #expect(throws: ControlClientError.protocolFailure) {
            try ControlSocketClient(location: scratch.location, answerTimeoutSeconds: 5)
                .action(.connect, profile: "Profile 1") { seen.append($0) }
        }
        #expect(seen == [begin, state(1)])
        #expect(fake.wait(seconds: 5))
    }

    @Test("a log event inside an action stream is a protocolFailure")
    func foreignFrameInStream() throws {
        let ledger = ActionLedger()
        let running = try RunningServer(handler: ledger.handler())
        let action = ActionRun(running.client)
        #expect(action.waitForProgress(1))
        try ledger.onlyQueue().push(Fixture.event("stray"))
        #expect(action.waitFinished())
        #expect(action.outcome.get() == .failure(.protocolFailure))
    }

    @Test("a waiting action takes a follower slot: with one allowed, a follow and a second action are busy, status works")
    func actionTakesFollowerSlot() throws {
        let ledger = ActionLedger()
        let running = try RunningServer(handler: ledger.handler(), limits: RunningServer.limits(followers: 1))
        let action = ActionRun(running.client)
        #expect(action.waitForProgress(1))

        #expect(throws: ControlClientError.busy) {
            try running.client.followLogs(profile: nil, initial: { _ in }, event: { _ in })
        }
        #expect(throws: ControlClientError.busy) {
            _ = try running.client.action(.disconnect, profile: "Profile 2") { _ in }
        }
        #expect(try running.client.status().profiles.count == 2)

        try ledger.onlyQueue().finish(with: .actionResult(result()))
        #expect(action.waitFinished())
        #expect(action.outcome.get() == .success(result()))
        // The slot is released once the action ends.
        #expect(eventually { running.server.activeConnections == 0 })
        let client = running.client
        let follow = BackgroundRun {
            try? client.followLogs(profile: nil, initial: { _ in }, event: { _ in })
        }
        #expect(eventually { ledger.queues.get().count == 2 })
        ledger.finishAll()
        #expect(follow.wait(seconds: 5))
    }

    @Test("an action that idles longer than the client's answer timeout between frames is not timed out")
    func idleWaitIsNotTimedOut() throws {
        let ledger = ActionLedger()
        let running = try RunningServer(handler: ledger.handler())
        // A three-second answer deadline (roomy enough for the begin frame
        // under a sanitizer), then silence until well past it: only the
        // indefinite follow read survives that.
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 3)
        let started = Date()
        let action = ActionRun(client)
        try #require(action.waitForProgress(1))
        let silenceEnds = started.addingTimeInterval(4.5)
        while Date() < silenceEnds { usleep(50_000) }
        #expect(action.outcome.get() == nil)
        let queue = try ledger.onlyQueue()
        queue.push(frame: .stateEvent(state(1, inputRequest: "credentials")))
        queue.finish(with: .actionResult(result(.failed, 2)))
        #expect(action.waitFinished())
        #expect(action.outcome.get() == .success(result(.failed, 2)))
        #expect(action.progress.get() == [state(0), state(1, inputRequest: "credentials")])
    }
}

/// Stands in for the app's process exiting: `wait` returns once `exited` is
/// signalled (or throws `timedOut` when `neverExits`).
private final class StubProcessExit: ControlProcessExitWatching, ControlProcessExitWatch, @unchecked Sendable {
    let watched = Locked<[pid_t]>([])
    let answered = Locked(false)
    let exited = DispatchSemaphore(value: 0)
    var neverExits = false

    func watch(_ pid: pid_t) throws(ControlClientError) -> any ControlProcessExitWatch {
        watched.mutate { $0.append(pid) }
        return self
    }

    func wait(until deadline: ControlDeadline) throws(ControlClientError) {
        if neverExits { throw .timedOut }
        guard exited.wait(timeout: .now() + 30) == .success else { throw .timedOut }
    }
}
