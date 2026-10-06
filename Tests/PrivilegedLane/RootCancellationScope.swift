#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport

/// Replaces and restores process signal dispositions. `signal` returns a null
/// pointer for the default disposition, so the previous handlers are optional.
enum LaneSignalHandlers {
    static func install(_ numbers: [Int32]) -> [sig_t?] {
        numbers.map { signal($0, zeovpn_lane_signal_noop) }
    }
    static func restore(_ numbers: [Int32], _ previous: [sig_t?]) {
        for (number, handler) in zip(numbers, previous) { signal(number, handler) }
    }
    /// Runs unprivileged from SIG_DFL, the null disposition that crashed the root scope.
    static func selfTest() throws {
        let numbers = [SIGUSR1, SIGUSR2]
        for number in numbers { signal(number, SIG_DFL) }
        let previous = install(numbers)
        guard previous.allSatisfy({ $0 == nil }) else { throw GuardFailure.signalHandlers }
        restore(numbers, previous)
        let restored = numbers.map { signal($0, SIG_DFL) }
        guard restored.allSatisfy({ $0 == nil }) else { throw GuardFailure.signalHandlers }
    }
}

/// Installed before root path validation and retained through final cleanup.
final class RootCancellationScope {
    let cancellation = LaneCancellation()
    private let signals = [SIGINT, SIGTERM, SIGHUP, SIGQUIT]
    private let previous: [sig_t?]
    private let sources: [any DispatchSourceSignal]
    private var closed = false
    init() throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        previous = LaneSignalHandlers.install(signals)
        let cancellation = cancellation
        sources = signals.map { number in
            let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
            source.setEventHandler { cancellation.request() }
            return source
        }
    }
    func start() async {
        for source in sources {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                source.setRegistrationHandler { continuation.resume() }
                source.resume()
            }
        }
    }
    func close() {
        if closed { return }
        sources.forEach { $0.cancel() }
        LaneSignalHandlers.restore(signals, previous)
        closed = true
    }
}
#endif
