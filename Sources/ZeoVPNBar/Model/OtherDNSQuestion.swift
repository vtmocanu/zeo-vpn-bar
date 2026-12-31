#if ZEOVPN_ROUTE_SLICE
import VPNCore
import VPNRuntime

/// What a VPN's page asks this Mac's DNS settings: once when the page opens
/// and again when the VPN's names change; never on a timer.
struct OtherDNSQuestion: Equatable, Sendable {
    let attemptID: AttemptID?
    let names: [DNSDomain]

    /// Nil while the VPN's names are not in place.
    init?(_ details: RuntimeConnectionDetails?) {
        guard let names = OtherDNSDisplay.names(details) else { return nil }
        attemptID = details?.attemptID
        self.names = names
    }

    /// Nil without a finding.
    func answer() async -> OtherDNSDisplay? {
        await Task.detached { OtherDNSDisplay(DNSInventory.read(), names: names) }.value
    }
}
#endif
