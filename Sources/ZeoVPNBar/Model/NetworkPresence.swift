import Dispatch
import Network

/// Whether the Mac has any network to send through, as the system says.
final class NetworkPresence: Sendable {
    private let monitor = NWPathMonitor()

    init() { monitor.start(queue: DispatchQueue(label: "zeovpn.network-presence")) }

    deinit { monitor.cancel() }

    var isPresent: Bool { monitor.currentPath.status == .satisfied }
}
