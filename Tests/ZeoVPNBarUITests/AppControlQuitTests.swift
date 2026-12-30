import AppControl
import Darwin
import Foundation
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #19 M2: `zeovpn quit` answers first, then quits through the same
/// terminate path as the menu's Quit, so waiting commands and follows end as
/// they do for the menu.
@Suite("App control: quit", .timeLimit(.minutes(1)))
@MainActor
struct AppControlQuitTests {
    @Test("quit answers before it terminates, and a second request joins the first")
    func answersThenTerminates() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        var terminations = 0
        h.model.terminateApp = { terminations += 1 }

        let first = h.model.controlAnswer(ControlRequest(operation: .quit))
        #expect(first.frames == [.quitAccepted])
        #expect(first.follow == nil)
        await Task.yield()
        #expect(terminations == 0, "nothing terminates until the answer has been written")

        let second = h.model.controlAnswer(ControlRequest(operation: .quit))
        #expect(second.frames == [.quitAccepted])
        #expect(second.unsubscribe == nil, "a joined request requests no second terminate")

        // The server calls this once the answer frame is written.
        first.unsubscribe?()
        #expect(await eventually { terminations == 1 })
        second.unsubscribe?()
        try await Task.sleep(for: .milliseconds(50))
        #expect(terminations == 1)
    }

    @Test("over the socket: quit returns once the app is gone; a waiting connect is appStoppedFirst and a follow ends")
    func endsWaitersAsTheMenuDoes() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let base = try ShortTemporaryDirectory()
        defer { base.remove() }
        let location = ControlEndpointLocation(directory: base.path + "/ep")
        let endpoint = try AppControlEndpoint.open(model: h.model, location: location).get()
        let exit = StubAppExit()
        // The terminate stub does what the app's terminate does to the
        // channel (applicationWillTerminate), then reports the process gone.
        h.model.terminateApp = {
            AppControlEndpoint.shutDown(model: h.model, endpoint: endpoint)
            exit.exited.signal()
        }

        let connect = ConnectOnThread(location: location, profile: "Profile A")
        #expect(await eventually { h.model.runtimeStates[a.id]?.attemptID != nil })
        let attempt = try #require(h.model.runtimeStates[a.id]?.attemptID)
        #expect(await eventually { h.engine.session(attempt) != nil && !h.model.controlActions.isEmpty })
        let follow = QuitFollower(location: location, answerTimeoutSeconds: 30)
        #expect(await eventually { follow.started.get() && h.model.controlFollows.count == 1 })

        let quit: Result<Bool, ControlClientError> = await onOwnThread {
            do throws(ControlClientError) {
                try ControlSocketClient(location: location, answerTimeoutSeconds: 30, exitWatcher: exit)
                    .quit(deadline: .after(seconds: 30))
                return .success(true)
            } catch {
                return .failure(error)
            }
        }
        #expect(quit == .success(true))
        #expect(exit.watched.get() == [getpid()])
        #expect(connect.wait(seconds: 10))
        #expect(connect.outcome.get() == .failure(.appStoppedFirst))
        #expect(follow.wait(seconds: 10))
        #expect(follow.outcome.get() == .ended)
        #expect(h.model.controlActions.isEmpty)
        #expect(h.model.controlFollows.isEmpty)
        #expect(throws: ControlClientError.appNotRunning) { try ControlSocketClient(location: location).status() }
        await h.model.disconnect(a.id)
    }
}

/// Stands in for the app's process exiting.
final class StubAppExit: ControlProcessExitWatching, ControlProcessExitWatch, @unchecked Sendable {
    let watched = LockedValue<[pid_t]>([])
    let exited = DispatchSemaphore(value: 0)

    func watch(_ pid: pid_t) throws(ControlClientError) -> any ControlProcessExitWatch {
        watched.mutate { $0.append(pid) }
        return self
    }

    func wait(until deadline: ControlDeadline) throws(ControlClientError) {
        guard exited.wait(timeout: .now() + 30) == .success else { throw .timedOut }
    }
}

/// `zeovpn connect` on its own thread, so its blocking reads hold no pool thread.
final class ConnectOnThread: @unchecked Sendable {
    let outcome = LockedValue<Result<ControlActionResult, ControlClientError>?>(nil)
    private let done = DispatchSemaphore(value: 0)

    init(location: ControlEndpointLocation, profile: String) {
        let outcome = outcome, done = done
        Thread.detachNewThread {
            do throws(ControlClientError) {
                let result = try ControlSocketClient(location: location, answerTimeoutSeconds: 30)
                    .action(.connect, profile: profile) { _ in }
                outcome.set(.success(result))
            } catch {
                outcome.set(.failure(error))
            }
            done.signal()
        }
    }

    func wait(seconds: Double) -> Bool { done.wait(timeout: .now() + seconds) == .success }
}
