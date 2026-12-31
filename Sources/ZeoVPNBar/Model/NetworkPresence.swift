import Dispatch
import Foundation
import Network

/// Whether the Mac has any network to send through, as the system says.
final class NetworkPresence: Sendable {
    /// `@unchecked Sendable`: the lock guards both values.
    private final class Losses: @unchecked Sendable {
        private let lock = NSLock()
        private var isPresent = false
        private var number: UInt64 = 0

        var count: UInt64 { lock.withLock { number } }

        func update(_ nowPresent: Bool) {
            lock.withLock {
                if isPresent, !nowPresent { number += 1 }
                isPresent = nowPresent
            }
        }
    }

    private let monitor = NWPathMonitor()
    private let counter = Losses()

    init() {
        monitor.pathUpdateHandler = { [counter] in counter.update($0.status == .satisfied) }
        monitor.start(queue: DispatchQueue(label: "zeovpn.network-presence"))
    }

    deinit { monitor.cancel() }

    var isPresent: Bool { monitor.currentPath.status == .satisfied }

    /// How often the network went away. A loss between two looks shows here
    /// when the network is back at the second one.
    var losses: UInt64 { counter.count }
}
