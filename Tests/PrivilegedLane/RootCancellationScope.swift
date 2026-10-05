#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport

/// Installed before root path validation and retained through final cleanup.
final class RootCancellationScope {
    let cancellation = LaneCancellation()
    private let signals = [SIGINT, SIGTERM, SIGHUP, SIGQUIT]
    private let previous: [sig_t]
    private let sources: [any DispatchSourceSignal]
    private var closed = false
    init() throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        previous = signals.map { signal($0, zeovpn_lane_signal_noop) }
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
        for (number, handler) in zip(signals, previous) { signal(number, handler) }
        closed = true
    }
}
#endif
