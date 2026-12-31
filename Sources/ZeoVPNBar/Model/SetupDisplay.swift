import VPNCore

/// The first-run page: three steps, each with its real state. The steps show
/// how far the setup is; none of them holds the next one back.
struct SetupDisplay: Equatable, Sendable {
    enum StepState: Equatable, Sendable {
        case done
        case current
        case upcoming
        case unavailable

        /// The state in words, so that it does not depend on a colour.
        var text: String {
            switch self {
            case .done: return "done"
            case .current: return "current step"
            case .upcoming: return "comes later"
            case .unavailable: return "not available"
            }
        }
    }

    struct Step: Equatable, Sendable {
        let number: Int
        let title: String
        let state: StepState
        let text: String

        var accessibilityLabel: String { "Step \(number) of \(SetupDisplay.stepCount), \(title), \(state.text)" }
    }

    static let stepCount = 3
    static let title = "Set up Zeo VPN Bar"
    static let introduction = "Three steps. You can connect several VPNs at once."
    static let storage = "Passwords and passphrases can be saved in the Keychain. An imported client certificate is kept in a private folder of the app. Neither is written to a profile file or a log."

    let helper: Step
    let addVPN: Step
    let connect: Step
    /// Exactly what the helper's status offers.
    let helperActions: [HelperAction]

    init(helperStatus: HelperStatus) {
        let helperState: StepState
        var helperText = helperStatus.summary
        switch helperStatus {
        case .ready:
            helperState = .done
            // The summary has the number of active leases, which can outlive the profiles.
            helperText += " It creates the VPN's network interface and handles its cleanup."
        case .notIncludedInThisBuild:
            helperState = .unavailable
        default:
            helperState = .current
        }
        helper = Step(number: 1, title: "Install the helper", state: helperState, text: helperText)
        addVPN = Step(number: 2, title: "Add your first VPN", state: helperState == .current ? .upcoming : .current,
                      text: "Pick what your organisation uses. You can add more later.")
        connect = helperState == .unavailable
            ? Step(number: 3, title: "Connect from the menu bar", state: .unavailable,
                   text: "Not available in this build: connecting needs the helper.")
            : Step(number: 3, title: "Connect from the menu bar", state: .upcoming,
                   text: "Flip a switch in the menu bar popover. The icon uses letters to show which VPNs are connecting or connected.")
        helperActions = helperStatus.actions
    }

    /// Whether the page replaces the profile list: both lists were read
    /// successfully, and both are empty then and now. Cleanup records in
    /// recovery may hide a pending deletion, so they keep the list.
    static func applies(
        storeStatus: StoreStatus, cleanupInRecovery: Bool, settled: SettledSidebar?, profiles: Int, pendingDeletions: Int
    ) -> Bool {
        storeStatus == .ready && !cleanupInRecovery && settled == SettledSidebar(profiles: [], pending: []) && profiles == 0 && pendingDeletions == 0
    }
}

/// A kind of VPN that the page offers. Only an available one opens the editor.
enum SetupChoice: CaseIterable, Sendable {
    case globalProtect
    case anyConnect
    case openVPN

    /// The protocol the editor starts with; nil while there is no such engine.
    var preset: OpenConnectProtocol? {
        switch self {
        case .globalProtect: return .globalProtect
        case .anyConnect: return .anyConnect
        case .openVPN: return nil
        }
    }

    var title: String {
        switch self {
        case .globalProtect: return "GlobalProtect"
        case .anyConnect: return "AnyConnect compatible"
        case .openVPN: return "OpenVPN file"
        }
    }

    /// The reason stands next to the choice, so that nobody looks for the
    /// certificate import where macOS does not support it.
    func text(importsCertificates: Bool, importsOpenVPN: Bool = false) -> String {
        switch self {
        case .globalProtect: return "Portal or gateway, password and second factor"
        case .anyConnect:
            return importsCertificates
                ? "Password or a client certificate file"
                : "Password. Importing a client certificate needs macOS 15 or newer."
        case .openVPN: return importsOpenVPN ? "An .ovpn file from your administrator" : "Not available yet"
        }
    }
}

extension AppModel {
    var showsSetup: Bool {
        SetupDisplay.applies(storeStatus: storeStatus, cleanupInRecovery: manifestInRecovery, settled: settledSidebar,
                             profiles: profiles.count, pendingDeletions: pendingDeletions.count)
    }
}
