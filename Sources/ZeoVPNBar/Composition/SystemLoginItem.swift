// Compiles only with the live helper flag: an unsigned app must not link the
// service-management framework, and must not register itself.
#if ZEOVPN_LIVE_XPC
import ServiceManagement

/// The app itself as a login item. Only the production graph creates this.
struct SystemLoginItem: LoginItemService {
    func status() async -> LoginItemStatus {
        switch SMAppService.mainApp.status {
        case .enabled: return .on
        // macOS can report either before the first registration.
        case .notRegistered, .notFound: return .off
        case .requiresApproval: return .approvalNeeded
        @unknown default: return .unavailable
        }
    }

    // The errors are not kept: the state read afterwards is what counts.
    func turnOn() async { try? SMAppService.mainApp.register() }
    func turnOff() async { try? await SMAppService.mainApp.unregister() }

    @MainActor func openSystemSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }
}
#endif
