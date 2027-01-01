import AppKit
import Foundation
import PrivilegedIPC
import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #41: the pure displays behind the popover and the menu bar icon.
@Suite("Popover display")
@MainActor
struct PopoverDisplayTests {
    typealias Status = ProfileStatusDisplay
    typealias Row = PopoverRowDisplay

    static let attempt = AttemptID()
    static let lease = CleanupSummary(scope: .leaseRelease, retryable: true, failures: [.helper(.unavailable)])
    static let deletion = CleanupSummary(scope: .profileDeletion, retryable: true, failures: [])
    static let slot = CredentialSlotID(rawValue: "login-password")!

    /// Every failure except the user's own cancel.
    static let failures: [RuntimeFailureCause] = [
        .authenticationRejected, .helperDenied(.helper(.unavailable)), .helperDenied(.leaseIntentNotRecorded),
        .timedOut(.connecting), .timedOut(.disconnecting), .processExited(status: nil), .processExited(status: 7),
        .cleanupFailed, .credentialStoreFailure(status: -25_308), .pinMismatch, .samlRequired, .unsupportedForm,
        .gatewayUnreachable, .gatewayRouteUnusable, .stoppedPassingData, .runnerUntrusted, .interfaceUnavailable, .identityUnavailable,
        .identityFileFailed, .certificatePassphrase, .launchFailed, .engineCrashed, .engineExited, .helperStopped, .invalidMetadata,
        .ipChangedOnReconnect, .sessionRejected, .invalidAuthResult, .importUnusable, .keychainLocked, .keyPassphrase, .helperTooOld,
        .serverCertificate, .clientCertificate, .noCommonCipher, .serverTooOld, .serverCompression, .nameNotAnswered, .serverNotAnswering, .serverLost,
        .handshakeFailed, .serverEnded, .networkSettingsChanged,
        .exclusionUnreadable(range: "a.example.com"),
    ]

    static let reasons: [ConnectUnavailableReason] = [
        .storeUnavailable, .helperNotReady, .cleanupRecordsNeedRecovery, .deletionPending, .busy,
        .profileIncomplete, .importIncomplete, .checkingSettings, .settingsUnavailable, .profileSaveBusy,
        .ownCleanupOpen, .waitsForCleanup(["Work VPN"]),
    ]

    static func details(
        attemptID: AttemptID? = attempt, interface: String? = "utun256", address: String? = "192.0.2.10", reconnecting: Bool = false
    ) throws -> RuntimeConnectionDetails {
        var value = RuntimeConnectionDetails(attemptID: attemptID)
        value.interfaceName = interface.map { TunnelInterfaceName(rawValue: $0)! }
        value.metadata = try address.map { try ConnectionDetailsUITests.metadata(address: $0) }
        value.isReconnecting = reconnecting
        return value
    }

    static func row(
        _ state: ProfileRuntimeState, _ control: ConnectControl, details: RuntimeConnectionDetails? = nil,
        name: String = "Profile A", canRetryCleanup: Bool = true, warning: String? = nil,
        reconnect: ReconnectStatus? = nil, id: ProfileID = ProfileID(), namesWait: Bool = false
    ) -> Row {
        Row(id: id, name: name, state: state, details: details, control: control,
            canRetryCleanup: canRetryCleanup, warning: warning, reconnect: reconnect, namesWait: namesWait)
    }

    // MARK: Status

    @Test("every runtime state has its mark, state line and detail")
    func statusPerState() throws {
        let form = try GatewayChallengeUITests.form()
        let cases: [(ProfileRuntimeState, Status.Mark, String, String?)] = [
            (.disconnected, .off, "Disconnected", nil),
            (.connecting(Self.attempt), .working, "Connecting…", nil),
            (.waitingForAuthentication(Self.attempt, .credentials([Self.slot])), .needsUser, "Needs credentials", nil),
            (.waitingForAuthentication(Self.attempt, .engineChallenge(form)), .needsUser,
             "Server asks a question", "Second factor or another sign-in step"),
            (.waitingForCredentialAccess(Self.attempt), .needsUser, "Waiting for the Keychain", "Unlock this Mac, then try again"),
            (.finalizingCredentials(Self.attempt), .working, "Finishing sign-in…", nil),
            (.connected(Self.attempt), .connected, "Connected", nil),
            (.connectedWithPersistenceWarning(Self.attempt, slots: [Self.slot: -25308]), .connected, "Connected, credential not saved", nil),
            (.disconnecting(Self.attempt), .working, "Disconnecting…", nil),
            (.cleanupPending(Self.lease), .needsUser, "Cleanup not finished", "The last connection did not end completely"),
            (.cleanupPending(Self.deletion), .needsUser, "Cleanup not finished", "This profile is being deleted."),
        ]
        for (state, mark, line, detail) in cases {
            let status = Status(state, isReconnecting: false)
            #expect(status.mark == mark, "\(line)")
            #expect(status.line == line)
            #expect(status.detail == detail)
        }
    }

    @Test("only the user's own cancel is not a failure; every other cause keeps the failed mark, Details and the failed shield")
    func cancelledAndFailed() {
        let cancelled = Self.row(.failed(.userCancelled), .connect)
        #expect(cancelled.mark == .off)
        #expect(cancelled.line == "Cancelled")
        #expect(cancelled.secondary == nil)
        #expect(cancelled.primary == .connect)
        #expect(MenuBarIconDisplay(storeStatus: .ready, rows: [cancelled]).kind == .idle)
        for cause in Self.failures {
            let row = Self.row(.failed(cause), .connect)
            #expect(row.mark == .failed)
            #expect(row.line == "Connection failed · " + RuntimeText.failure(cause))
            #expect(row.secondary == .details)
            #expect(row.primary == .connect)
            #expect(MenuBarIconDisplay(storeStatus: .ready, rows: [row]).kind == .failed)
        }
    }

    @Test("reconnecting shows only on a connected state of the same attempt, and hides the address")
    func reconnecting() throws {
        let live = try Self.details(reconnecting: true)
        for state in [ProfileRuntimeState.connected(Self.attempt), .connectedWithPersistenceWarning(Self.attempt, slots: [Self.slot: -25308])] {
            let row = Self.row(state, .disconnect, details: live)
            #expect(row.mark == .recovering)
            #expect(row.line == "Reconnecting…")
            #expect(row.facts == nil)
            #expect(row.primary == .disconnect)
        }
        #expect(Status(.connecting(Self.attempt), details: live).mark == .working)
        #expect(Status(.disconnected, details: live).mark == .off)
        #expect(Status(.connected(AttemptID()), details: live).mark == .connected)
        #expect(Status(.disconnected, details: try Self.details(attemptID: nil, reconnecting: true)).mark == .off)
    }

    // MARK: Rows

    @Test("interface and address show only for the current attempt's live tunnel")
    func facts() throws {
        let state = ProfileRuntimeState.connected(Self.attempt)
        #expect(Self.row(state, .disconnect, details: try Self.details()).facts == "utun256 · 192.0.2.10")
        #expect(Self.row(state, .disconnect, details: try Self.details(address: nil)).facts == "utun256")
        #expect(Self.row(state, .disconnect, details: try Self.details(interface: nil)).facts == nil)
        #expect(Self.row(state, .disconnect, details: nil).facts == nil)
        #expect(Self.row(state, .disconnect, details: try Self.details(attemptID: AttemptID())).facts == nil)
        #expect(Self.row(.disconnecting(Self.attempt), .unavailable(.busy), details: try Self.details()).facts == nil)
    }

    @Test("each connect control gives its own primary action, and the waiting states keep Cancel")
    func primaryPerControl() throws {
        #expect(Self.row(.disconnected, .connect).primary == .connect)
        #expect(Self.row(.connected(Self.attempt), .disconnect).primary == .disconnect)
        #expect(Self.row(.connecting(Self.attempt), .cancel).primary == .cancel)
        let waiting: [(ProfileRuntimeState, Row.Secondary)] = [
            (.waitingForAuthentication(Self.attempt, .credentials([Self.slot])), .enter),
            (.waitingForAuthentication(Self.attempt, .engineChallenge(try GatewayChallengeUITests.form())), .answer),
            (.waitingForCredentialAccess(Self.attempt), .tryAgain),
        ]
        for (state, secondary) in waiting {
            let row = Self.row(state, .cancel)
            #expect(row.primary == .cancel)
            #expect(row.secondary == secondary)
        }
        #expect(Self.row(.connectedWithPersistenceWarning(Self.attempt, slots: [Self.slot: -25308]), .disconnect).secondary == .details)
        for state in [ProfileRuntimeState.disconnected, .connecting(Self.attempt), .finalizingCredentials(Self.attempt), .connected(Self.attempt)] {
            #expect(Self.row(state, .cancel).secondary == nil)
        }
        for backend in VPNBackend.allCases {
            let row = Self.row(.disconnected, .notInstalled(backend))
            #expect(row.primary == .disabled)
            #expect(row.line == UIText.backend(backend) + " engine not installed")
        }
    }

    @Test("every unavailable reason disables the switch and shows its own text once")
    func unavailableReasons() {
        for reason in Self.reasons {
            let idle = Self.row(.disconnected, .unavailable(reason))
            #expect(idle.primary == .disabled)
            #expect(idle.line == reason.text)
            #expect(idle.notes == [])
            let failed = Self.row(.failed(.gatewayUnreachable), .unavailable(reason))
            #expect(failed.primary == .disabled)
            #expect(failed.line.hasPrefix("Connection failed"))
            #expect(failed.notes == [reason.text])
        }
        #expect(Self.row(.disconnecting(Self.attempt), .unavailable(.busy)).notes == [])
        #expect(Self.row(.cleanupPending(Self.deletion), .unavailable(.deletionPending)).notes == ["This profile is being deleted."])
    }

    @Test("Retry shows for an unreleased lease only while the model accepts it, beside the switch")
    func cleanupRetry() {
        let owed = Self.row(.cleanupPending(Self.lease), .connect)
        #expect(owed.secondary == .retryCleanup)
        #expect(owed.primary == .connect)
        #expect(Self.row(.cleanupPending(Self.lease), .connect, canRetryCleanup: false).secondary == nil)
        #expect(Self.row(.cleanupPending(Self.deletion), .unavailable(.deletionPending)).secondary == nil)
    }

    @Test("names are sanitized, and a warning shows whatever the state is")
    func nameAndWarning() {
        #expect(Self.row(.disconnected, .connect, name: "A\u{202E}B").name == "A\u{FFFD}B")
        for state in [ProfileRuntimeState.disconnected, .failed(.userCancelled), .connected(Self.attempt)] {
            #expect(Self.row(state, .connect, warning: "Example warning").warning == "Example warning")
            #expect(Self.row(state, .connect).warning == nil)
            #expect(Self.row(state, .connect).warnings.isEmpty)
            #expect(Self.row(state, .connect, warning: "First\nSecond").warnings == ["First", "Second"])
        }
    }

    // MARK: Automatic reconnect

    @Test("a waiting or running retry shows its number in the working tone with Cancel, and is no failure")
    func retry() {
        let waiting = ReconnectStatus.waiting(number: 2, next: .now.advanced(by: .seconds(5)))
        let failed = ProfileRuntimeState.failed(.gatewayUnreachable)
        for control in [ConnectControl.connect, .unavailable(.checkingSettings)] {
            let row = Self.row(failed, control, reconnect: waiting)
            #expect(row.mark == .working)
            #expect(row.line == "Reconnecting, try 2 of 5")
            #expect(row.notes.first == "Connection failed · " + RuntimeText.failure(.gatewayUnreachable))
            #expect(row.primary == .cancel)
            #expect(!Self.overclaims(([row.line] + row.notes).joined(separator: " ")))
            #expect(MenuBarIconDisplay(storeStatus: .ready, rows: [row]).kind == .idle)
        }
        let trying = Self.row(.connecting(Self.attempt), .cancel, reconnect: .trying(number: 2))
        #expect(trying.line == "Reconnecting, try 2 of 5")
        #expect(trying.notes == ["Connecting…"])
        #expect(trying.primary == .cancel)
    }

    @Test("a try the supervisor still lists never covers teardown, cleanup, a prompt or a connection")
    func stateWinsOverRetry() throws {
        let trying = ReconnectStatus.trying(number: 2)
        let id = ProfileID()
        let states: [(ProfileRuntimeState, ConnectControl)] = [
            (.disconnecting(Self.attempt), .unavailable(.busy)), (.cleanupPending(Self.lease), .connect),
            (.cleanupPending(Self.deletion), .unavailable(.deletionPending)),
            (.waitingForAuthentication(Self.attempt, .credentials([Self.slot])), .cancel),
            (.waitingForAuthentication(Self.attempt, .engineChallenge(try GatewayChallengeUITests.form())), .cancel),
            (.waitingForCredentialAccess(Self.attempt), .cancel), (.connected(Self.attempt), .disconnect),
            (.connectedWithPersistenceWarning(Self.attempt, slots: [Self.slot: -25308]), .disconnect),
        ]
        for (state, control) in states {
            #expect(trying.shown(beside: state) == nil)
            #expect(Self.row(state, control, reconnect: trying, id: id) == Self.row(state, control, id: id))
        }
        for state in [ProfileRuntimeState.disconnected, .failed(.gatewayUnreachable), .connecting(Self.attempt), .finalizingCredentials(Self.attempt)] {
            #expect(trying.shown(beside: state) == trying)
            #expect(Self.row(state, .connect, reconnect: trying).line == "Reconnecting, try 2 of 5")
        }
    }

    @Test("a stopped sequence adds its reason, and the row stays what it was")
    func stoppedRetry() {
        let failed = ProfileRuntimeState.failed(.gatewayUnreachable)
        let row = Self.row(failed, .connect, reconnect: .stopped(.policy(.triesUsed)))
        #expect(row.mark == .failed)
        #expect(row.line == Self.row(failed, .connect).line)
        #expect(row.notes == ["Gave up after 5 tries"])
        #expect(row.primary == .connect)
        let ended = Self.row(.failed(.sessionRejected), .connect, reconnect: .stopped(.policy(.causeNotEligible(.sessionRejected))))
        #expect(ended.notes == ["Not reconnecting automatically after this failure"])
        let asks = Self.row(.waitingForCredentialAccess(Self.attempt), .cancel, reconnect: .stopped(.needsUser))
        #expect(asks.mark == .needsUser)
        #expect(asks.notes.contains("Stopped reconnecting: the sign-in needs you"))
        let unavailable = Self.row(.disconnected, .unavailable(.helperNotReady), reconnect: .stopped(.policy(.triesUsed)))
        #expect(unavailable.line == ConnectUnavailableReason.helperNotReady.text)
        #expect(unavailable.notes == ["Gave up after 5 tries"])
        let owed = Self.row(.cleanupPending(Self.lease), .connect, reconnect: .stopped(.policy(.cleanupUnconfirmed)))
        #expect(owed.notes.last == "Not reconnecting: cleanup of the last connection is not confirmed")
    }

    // MARK: Icon and header

    @Test("attention outranks failed, failed outranks connected, and the counts and sentence say what the rows do")
    func iconPrecedence() throws {
        let up = Self.row(.connected(Self.attempt), .disconnect)
        let off = Self.row(.disconnected, .connect)
        let failed = Self.row(.failed(.gatewayUnreachable), .connect)
        let waiting = Self.row(.waitingForCredentialAccess(Self.attempt), .cancel)
        let owed = Self.row(.cleanupPending(Self.lease), .connect)
        let recovering = Self.row(.connected(Self.attempt), .disconnect, details: try Self.details(reconnecting: true))
        let lab = Self.row(.connected(Self.attempt), .disconnect, name: "Lab")
        let starting = Self.row(.connecting(Self.attempt), .cancel)
        let retrying = Self.row(.failed(.gatewayUnreachable), .connect, reconnect: .trying(number: 1))
        let cases: [([Row], MenuBarIconDisplay.Kind, String, String)] = [
            ([off], .idle, "0 of 1 connected", ": 0 of 1 connected"),
            ([up, off], .connected, "1 of 2 connected", ", 1 connected: Profile A"),
            ([up, lab], .connected, "2 of 2 connected", ", 2 connected: Profile A, Lab"),
            ([up, failed], .failed, "1 of 2 connected", ", 1 connected: Profile A; 1 failed"),
            ([up, failed, waiting, starting, recovering], .needsAttention, "1 of 5 connected · 1 needs you",
             ", 1 connected: Profile A; 1 needs you; 1 failed; 1 connecting; 1 reconnecting"),
            ([waiting, owed], .needsAttention, "0 of 2 connected · 2 need you", ": 0 of 2 connected, 2 need you"),
            ([starting, off], .idle, "0 of 2 connected", ": 0 of 2 connected, 1 connecting"),
            ([recovering], .idle, "0 of 1 connected", ": 0 of 1 connected, 1 reconnecting"),
            ([retrying], .idle, "0 of 1 connected", ": 0 of 1 connected, 1 reconnecting"),
        ]
        for (rows, kind, header, summary) in cases {
            let icon = MenuBarIconDisplay(storeStatus: .ready, rows: rows)
            #expect(icon.kind == kind, "\(summary)")
            #expect(icon.header == header)
            #expect(icon.summary == "Zeo VPN Bar" + summary)
            // A failed check changes nothing that is about the profiles.
            let marked = MenuBarIconDisplay(storeStatus: .ready, rows: rows, failedChecks: 2)
            #expect(marked.kind == kind && marked.header == header && marked.labels == icon.labels)
            #expect(marked.summary == icon.summary + "; 2 checks failed")
        }
    }

    @Test("the icon without rows follows the store")
    func iconWithoutRows() {
        let loading = MenuBarIconDisplay(storeStatus: .loading, rows: [])
        #expect(loading.kind == .idle)
        #expect(loading.summary == "Zeo VPN Bar: loading profiles")
        let empty = MenuBarIconDisplay(storeStatus: .ready, rows: [])
        #expect(empty.kind == .idle)
        #expect(empty.header == nil)
        #expect(empty.summary == "Zeo VPN Bar: no profiles")
        let unreadable = MenuBarIconDisplay(storeStatus: .unreadable(.unexpected), rows: [])
        #expect(unreadable.kind == .needsAttention)
        #expect(unreadable.header == nil)
        #expect(unreadable.summary == "Zeo VPN Bar: profile storage needs attention")
        // The checks do not need the profiles.
        #expect(MenuBarIconDisplay(storeStatus: .loading, rows: [], failedChecks: 1).summary == "Zeo VPN Bar: loading profiles; 1 check failed")
    }

    @Test("every icon kind has its own symbol on this system, drawn as a template")
    func iconImages() {
        let names = MenuBarIconDisplay.Kind.allCases.map(MenuBarIcon.symbolName)
        #expect(Set(names).count == names.count)
        for kind in MenuBarIconDisplay.Kind.allCases {
            #expect(NSImage(systemSymbolName: MenuBarIcon.symbolName(kind), accessibilityDescription: nil) != nil)
            let image = MenuBarIcon.image(kind)
            #expect(image.isTemplate)
            #expect(image.size.width > 0)
        }
    }

    // MARK: Honesty and construction

    /// What the popover must not claim: the model has no such facts.
    static func overclaims(_ text: String) -> Bool {
        text.range(of: #"\b(applied|routes?|elapsed|\d+ (s|min|h))\b"#, options: [.regularExpression, .caseInsensitive]) != nil
    }

    @Test("no row claims a route count, applied settings or an elapsed time")
    func honestText() throws {
        for planted in ["3 routes", "Settings applied", "Connected · 2 h 14 min", "elapsed"] { #expect(Self.overclaims(planted)) }
        let states: [ProfileRuntimeState] = [
            .disconnected, .connecting(Self.attempt), .waitingForAuthentication(Self.attempt, .credentials([Self.slot])),
            .waitingForAuthentication(Self.attempt, .engineChallenge(try GatewayChallengeUITests.form())),
            .waitingForCredentialAccess(Self.attempt), .finalizingCredentials(Self.attempt), .connected(Self.attempt),
            .connectedWithPersistenceWarning(Self.attempt, slots: [Self.slot: -25308]), .disconnecting(Self.attempt),
            .cleanupPending(Self.lease), .cleanupPending(Self.deletion), .failed(.userCancelled),
        ]
        for state in states {
            for reconnecting in [false, true] {
                let row = Self.row(state, .connect, details: try Self.details(reconnecting: reconnecting))
                for text in [row.line, row.facts ?? ""] + row.notes { #expect(!Self.overclaims(text), "\(text)") }
            }
        }
    }

    @Test("the popover builds for every content, with and without a refusal")
    func builds() throws {
        let rows = [
            Self.row(.connected(Self.attempt), .disconnect, details: try Self.details(), warning: "Example warning"),
            Self.row(.waitingForAuthentication(Self.attempt, .credentials([Self.slot])), .cancel),
            Self.row(.waitingForCredentialAccess(Self.attempt), .cancel),
            Self.row(.cleanupPending(Self.lease), .connect),
            Self.row(.failed(.pinMismatch), .connect),
            Self.row(.disconnected, .notInstalled(.openVPN)),
        ]
        for content in [PopoverDisplay.Content.loading, .storageNeedsAttention, .empty, .rows(rows)] {
            let host = NSHostingView(rootView: PopoverContentView(
                display: PopoverDisplay(header: "1 of 6 connected", content: content, pendingDeletions: "1 deletion pending",
                                        helper: "Helper: ready", version: "0", canAddProfile: true),
                refusal: { $0 == rows[0].id ? "Refused" : nil }, perform: { _, _ in }, open: { _ in }, quit: {}
            ))
            host.layoutSubtreeIfNeeded()
            #expect(host.fittingSize.width == 320)
        }
    }
}
