/// Whether macOS opens the app at login, as macOS reports it.
enum LoginItemStatus: Equatable, Sendable, CaseIterable {
    case on
    case off
    /// Registered, but macOS does not open the app: never approved, or turned
    /// off in System Settings. macOS reports both the same way.
    case approvalNeeded
    /// A state this version does not know.
    case unavailable
    /// This build has no login item.
    case notIncluded
}

/// The app's own login item. macOS keeps the state; the app never stores it.
/// A request says nothing about its success: read the status afterwards.
protocol LoginItemService: Sendable {
    func status() async -> LoginItemStatus
    func turnOn() async
    func turnOff() async
    @MainActor func openSystemSettings()
}

/// The default of every graph but the production one of a signed live build,
/// so no test can register anything on the Mac it runs on.
struct LoginItemNotIncluded: LoginItemService {
    func status() async -> LoginItemStatus { .notIncluded }
    func turnOn() async {}
    func turnOff() async {}
    @MainActor func openSystemSettings() {}
}

/// The "open at login" option of the Settings page.
struct LoginItemDisplay: Equatable {
    static let title = "Open Zeo VPN Bar when I log in"

    let isOn: Bool
    let canChange: Bool
    let note: String?
    let offersSystemSettings: Bool
    let problem: String?

    /// `status` is nil until macOS was asked. `failedChange` is the value
    /// of the last change if macOS did not make it.
    init(status: LoginItemStatus?, isChanging: Bool, failedChange: Bool?) {
        isOn = status == .on
        canChange = !isChanging && (status == .on || status == .off)
        offersSystemSettings = status == .approvalNeeded
        note = switch status {
        case nil, .on, .off: nil
        case .approvalNeeded: "Approval needed in System Settings, under Login Items."
        case .unavailable: "macOS reports a state that this version of the app does not know."
        case .notIncluded: "Not included in this build."
        }
        problem = switch (failedChange, status) {
        case (true, .off): "macOS did not turn this on. Try again."
        case (false, .on): "macOS did not turn this off. Try again, or turn it off in System Settings, under Login Items."
        default: nil
        }
    }
}
