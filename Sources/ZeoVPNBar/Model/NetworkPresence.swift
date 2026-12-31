import Dispatch
import Foundation
import Network

/// Whether the Mac has any network to send through, as the system says.
final class NetworkPresence: Sendable {
    /// `@unchecked Sendable`: the lock guards both values.
    private final class Periods: @unchecked Sendable {
        private let lock = NSLock()
        private var isPresent = false
        private var number: UInt64 = 0

        var current: UInt64? { lock.withLock { isPresent ? number : nil } }

        func update(_ nowPresent: Bool) {
            lock.withLock {
                if nowPresent, !isPresent { number += 1 }
                isPresent = nowPresent
            }
        }
    }

    private let monitor = NWPathMonitor()
    private let periods = Periods()

    init() {
        monitor.pathUpdateHandler = { [periods] in periods.update($0.status == .satisfied) }
        monitor.start(queue: DispatchQueue(label: "zeovpn.network-presence"))
    }

    deinit { monitor.cancel() }

    var isPresent: Bool { monitor.currentPath.status == .satisfied }

    /// Another number after every loss of the network, so that one between two
    /// looks shows; nil without a network.
    var period: UInt64? { periods.current }
}
