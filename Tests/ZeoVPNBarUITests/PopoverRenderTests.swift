import AppKit
import Foundation
import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

let renderDirectory = ProcessInfo.processInfo.environment["ZEOVPN_RENDER_DIR"]

/// Writes the popover, the menu bar icon and the automatic reconnect views as
/// images, for the side-by-side comparison with the design mock. Runs only when asked, with
/// `ZEOVPN_RENDER_DIR` naming an existing directory. It launches no app and
/// reads no real store; focus, dismissal and the real status item are not
/// covered here.
@Suite("Popover images", .enabled(if: renderDirectory != nil))
@MainActor
struct PopoverRenderTests {
    static func write(_ view: some View, _ name: String, _ appearance: NSAppearance.Name, size: NSSize? = nil) throws {
        let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
        host.appearance = NSAppearance(named: appearance)
        host.frame = NSRect(origin: .zero, size: size ?? host.fittingSize)
        let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = host.appearance
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: bitmap)
        let data = try #require(bitmap.representation(using: .png, properties: [:]))
        let suffix = appearance == .darkAqua ? "dark" : "light"
        try data.write(to: URL(fileURLWithPath: try #require(renderDirectory)).appendingPathComponent("\(name)-\(suffix).png"))
    }

    private static func popover(
        _ content: PopoverDisplay.Content, rows: [PopoverRowDisplay] = [], question: String? = nil, keepsEditing: Bool = false,
        hidden: String? = nil, pending: String? = nil, helper: HelperStatus = .ready(activeLeaseCount: 0), refusal: String? = nil,
        shared: SameAddressesDisplay? = nil, sharedFailure: String? = nil, large: [LargeShareDisplay] = [], failedChecks: String? = nil
    ) -> some View {
        PopoverContentView(
            display: PopoverDisplay(
                header: MenuBarIconDisplay(storeStatus: .ready, rows: rows).header, content: content, hidden: hidden, sameAddresses: shared, largeShares: large, failedChecks: failedChecks, pendingDeletions: pending,
                helper: helper.title, version: AppVersion.current, canAddProfile: true
            ),
            refusal: { _ in refusal }, perform: { _, _ in }, open: { _ in }, quit: {}, quitQuestion: question, keepsEditing: keepsEditing,
            sameAddressesFailure: sharedFailure,
            largeShareFailures: sharedFailure.map { failure in Dictionary(uniqueKeysWithValues: large.map { ($0.id, failure) }) } ?? [:]
        )
    }

    @Test("popover contents and row states")
    func popovers() throws {
        typealias T = PopoverDisplayTests
        let form = try GatewayChallengeUITests.form()
        let mock = [
            T.row(.connected(T.attempt), .disconnect, details: try T.details(), name: "Work VPN"),
            T.row(.waitingForAuthentication(T.attempt, .engineChallenge(form)), .cancel, name: "Client Portal"),
            T.row(.failed(.pinMismatch), .connect, name: "Staging"),
            T.row(.disconnected, .notInstalled(.openVPN), name: "Lab"),
        ]
        let live: [PopoverRowDisplay] = [
            T.row(.disconnected, .connect, name: "Disconnected"),
            T.row(.connecting(T.attempt), .cancel, name: "Connecting"),
            T.row(.waitingForAuthentication(T.attempt, .credentials([T.slot])), .cancel, name: "Credentials"),
            T.row(.waitingForCredentialAccess(T.attempt), .cancel, name: "Keychain"),
            T.row(.connectedWithPersistenceWarning(T.attempt, slots: [T.slot: -25308]), .disconnect, details: try T.details(), name: "Not saved"),
            T.row(.connected(T.attempt), .disconnect, details: try T.details(reconnecting: true), name: "Reconnecting"),
        ]
        let ended: [PopoverRowDisplay] = [
            T.row(.disconnecting(T.attempt), .unavailable(.busy), name: "Disconnecting"),
            T.row(.cleanupPending(T.lease), .connect, name: "Cleanup owed"),
            T.row(.failed(.userCancelled), .connect, name: "Cancelled"),
            T.row(.failed(.authenticationRejected), .connect, name: "Failed"),
            T.row(.disconnected, .unavailable(.helperNotReady), name: "Unavailable"),
            T.row(.cleanupPending(T.lease), .unavailable(.ownCleanupOpen), name: "Work VPN"),
            T.row(.disconnected, .unavailable(.waitsForCleanup(["Work VPN"])), name: "Waits"),
        ]
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(Self.popover(.rows(mock), rows: mock), "popover", appearance)
            try Self.write(Self.popover(.rows(mock), rows: mock, question: "Quit Zeo VPN Bar? This disconnects Work VPN."), "popover-quit", appearance)
            try Self.write(Self.popover(.rows(live), rows: live), "popover-states-1", appearance)
            try Self.write(Self.popover(.rows(ended), rows: ended), "popover-states-2", appearance)
            try Self.write(Self.popover(.rows(mock + live + ended), rows: mock + live + ended), "popover-scrolling", appearance)
        }
    }

    @Test("the password prompt, next to the mock; with a refusal, and with more fields than fit")
    func passwordPrompt() throws {
        func slot(_ name: String, _ label: String, saved: Bool = true) throws -> CredentialSlotDescriptor {
            try CredentialSlotDescriptor(id: try #require(CredentialSlotID(rawValue: name)), kind: .password,
                                         persistencePolicy: saved ? .allowed : .forbidden, label: label)
        }
        let two = [try slot("login", "Login password for alex"), try slot("certificate", "Certificate passphrase")]
        let many = try (1...6).map { try slot("slot\($0)", "Password number \($0)", saved: $0 % 2 == 0) }
        let endpoints = try (1...16).map { try VPNEndpoint(host: "gateway-\($0).northern-region.example.com", port: 8443) }
        func texts(_ count: Int, _ reason: CredentialPromptContext.Reason?) -> [CredentialSlotID: String] {
            let context = CredentialPromptContext(endpoints: Array(endpoints.prefix(count)), reasons: reason.map { [two[0].id: $0] } ?? [:])
            return Dictionary(uniqueKeysWithValues: two.map { ($0.id, CredentialPromptText.explanation(context, $0)) })
        }
        for (name, slots, explanations, refused) in [
            ("popover-password", two, texts(1, nil), false), ("popover-password-refused", two, texts(1, nil), true),
            ("popover-password-many", many, [:], false), ("popover-password-other-server", two, texts(1, .savedForOtherServer), false),
            ("popover-password-without-server", two, texts(2, .savedWithoutServer), false),
            ("popover-password-16-servers", two, texts(16, .savedForOtherServer), false),
        ] {
            let session = PromptSession(surface: .popover) {}
            session.show(.credentials(ProfileID(), AttemptID()))
            if refused { session.refuse(slots[0].id, .secretTooLong) }
            let view = PopoverPromptView(name: "Staging", slots: slots, explanations: explanations, changeWarning: explanations.values.contains { $0.hasPrefix("The server") } ? PopoverPromptView.serverChangedText : nil, remembered: [], session: session,
                                         promptKey: try #require(session.key),
                                         submit: { _, _ in }, cancel: {}, back: {})
                .frame(width: PopoverContentView.width)
            for appearance in [NSAppearance.Name.aqua, .darkAqua] { try Self.write(view, name, appearance) }
        }
    }

    @Test("the server's question, next to the mock; asked again after a wrong code, and the largest one")
    func serverQuestion() throws {
        for (name, form) in [("popover-question", try GatewayChallengeUITests.form()),
                             ("popover-question-again", try GatewayChallengeUITests.form(promptID: 2, error: "Wrong code, try again")),
                             ("popover-question-largest", try PopoverQuestionTests.largest())] {
            let session = PromptSession(surface: .popover) {}
            session.show(.challenge(ProfileID(), AttemptID(), form.promptID))
            let view = PopoverQuestionView(name: "Client Portal", form: GatewayChallengeDisplay(form), session: session,
                                           submit: { _, _, _ in }, cancel: {}, back: {})
                .frame(width: PopoverContentView.width)
            for appearance in [NSAppearance.Name.aqua, .darkAqua] { try Self.write(view, name, appearance) }
        }
    }

    /// The longest text of every kind, to look for anything cut off.
    @Test("the longest texts at the popover's width")
    func longest() throws {
        typealias T = PopoverDisplayTests
        let form = try GatewayChallengeUITests.form()
        let name = "Work VPN for the northern region, second site"
        let warning = ClientIdentityExpiry.expires(inDays: 45, on: Date(timeIntervalSince1970: 1_790_000_000)).warning(in: .gmt)
        let address = try T.details(interface: "utun1023", address: "198.51.100.200")
        let connected: [PopoverRowDisplay] = [
            T.row(.connected(T.attempt), .disconnect, details: address, name: name, warning: warning),
            T.row(.connected(T.attempt), .disconnect, details: try T.details(reconnecting: true), name: name),
            T.row(.connectedWithPersistenceWarning(T.attempt, slots: [T.slot: -25308]), .disconnect, details: address, name: name, warning: warning),
        ]
        let waiting: [PopoverRowDisplay] = [
            T.row(.waitingForAuthentication(T.attempt, .credentials([T.slot])), .cancel, name: name),
            T.row(.waitingForAuthentication(T.attempt, .engineChallenge(form)), .cancel, name: name),
            T.row(.waitingForCredentialAccess(T.attempt), .cancel, name: name, warning: warning),
            T.row(.cleanupPending(T.lease), .connect, name: name),
        ]
        let failed: [PopoverRowDisplay] = [
            T.row(.failed(.samlRequired), .connect, name: name),
            T.row(.failed(.gatewayUnreachable), .connect, name: name, reconnect: .waiting(number: 2, next: .now)),
            T.row(.failed(.gatewayUnreachable), .connect, name: name, reconnect: .stopped(.policy(.hourlyLimit(.signInAttempts)))),
            T.row(.disconnected, .unavailable(.settingsUnavailable), name: name),
            T.row(.disconnected, .unavailable(.cleanupRecordsNeedRecovery), name: name),
        ]
        let question = "Quit Zeo VPN Bar? This disconnects \(name), Lab."
        let unsaved = " Any unsaved changes will be lost."
        let shared = SameAddressesDisplay(
            text: "\(name) and Lab both have routes for some of the same addresses. Of your VPNs, \(name) is used for them.",
            details: ProfileID(), pair: .init(first: ProfileID(), second: ProfileID(), digest: "")
        )
        let all = [RouteReportDisplay.partlyLocal, AppModel.silentServers, try #require(warning)].joined(separator: "\n")
        let warned: [PopoverRowDisplay] = [
            T.row(.connected(T.attempt), .disconnect, details: address, name: "Work VPN", warning: all),
            T.row(.connected(T.attempt), .disconnect, details: address, name: name, warning: all, namesWait: true),
            T.row(.disconnected, .connect, name: "Lab"),
        ]
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(Self.popover(.rows(warned), rows: warned), "all-warnings", appearance)
        }
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(Self.popover(.rows(connected), rows: connected, question: question), "width-connected", appearance)
            try Self.write(Self.popover(.rows(waiting), rows: waiting, question: question + unsaved, keepsEditing: true), "width-waiting", appearance)
            try Self.write(Self.popover(.rows(failed), rows: failed, hidden: "3 hidden", pending: "2 deletions pending", helper: .paused,
                                        failedChecks: "2 checks failed"), "width-failed", appearance)
            try Self.write(Self.popover(.rows(Array(failed.prefix(1))), rows: failed, helper: .notIncludedInThisBuild,
                                        refusal: "Cleanup records need recovery before cleanup can run."), "width-refused", appearance)
            try Self.write(Self.popover(.empty, helper: .unreachableOrUntrusted), "width-empty", appearance)
            try Self.write(Self.popover(.storageNeedsAttention, helper: .paused), "width-storage", appearance)
            try Self.write(Self.popover(.allHidden), "width-all-hidden", appearance)
            try Self.write(Self.popover(.rows(Array(connected.prefix(1))), rows: Array(connected.prefix(1)), hidden: "3 hidden"), "width-hidden", appearance)
            try Self.write(Self.popover(.rows(connected), rows: connected, hidden: "3 hidden", shared: shared), "width-shared", appearance)
            try Self.write(Self.popover(.rows(connected), rows: connected, shared: shared, sharedFailure: "A newer app version wrote the settings."),
                           "width-shared-refused", appearance)
            let large = [name, "Lab"].map { LargeShareDisplay(id: ProfileID(), name: $0, percent: 23, isComplete: $0 == "Lab") }
            try Self.write(Self.popover(.rows(connected), rows: connected, shared: shared, large: large), "width-large-share", appearance)
            try Self.write(Self.popover(.rows(connected), rows: connected, sharedFailure: "A newer app version wrote the settings.", large: large),
                           "width-large-share-refused", appearance)
            try Self.write(Self.popover(.loading), "width-loading", appearance)
        }
    }

    @Test("the popover over real models with temporary stores: profiles, none, and damaged storage")
    func modelBacked() async throws {
        let h = try await UIHarness.make(profiles: [UIFixtures.profile(UIFixtures.nameA), UIFixtures.profile(UIFixtures.nameB)])
        let empty = try await UIHarness.make()
        let damaged = try await UIHarness.make(beforeLoad: { directory in
            try Data("{".utf8).write(to: directory.appendingPathComponent("profiles.json"))
        })
        #expect(damaged.model.popoverDisplay.content == .storageNeedsAttention)
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(PopoverView(model: h.model), "popover-model", appearance)
            try Self.write(PopoverView(model: empty.model), "popover-empty", appearance)
            try Self.write(PopoverView(model: damaged.model), "popover-storage", appearance)
        }
    }

    @Test("automatic reconnect: popover rows, the profile page while a retry waits, and the editor option")
    func automaticReconnect() async throws {
        typealias T = PopoverDisplayTests
        let failed = ProfileRuntimeState.failed(.gatewayUnreachable)
        let rows: [PopoverRowDisplay] = [
            T.row(failed, .connect, name: "Waiting", reconnect: .waiting(number: 2, next: .now)),
            T.row(.connecting(T.attempt), .cancel, name: "Trying", reconnect: .trying(number: 2)),
            T.row(failed, .connect, name: "Gave up", reconnect: .stopped(.policy(.triesUsed))),
            T.row(failed, .connect, name: "Sign-in limit", reconnect: .stopped(.policy(.hourlyLimit(.signInAttempts)))),
            T.row(.failed(.sessionRejected), .connect, name: "Not retried",
                  reconnect: .stopped(.policy(.causeNotEligible(.sessionRejected)))),
        ]
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        // The clock stands still, so every image shows the same countdown.
        let now = ReconnectClockReading.current()
        let h = try await M8UIHarness.make(profiles: [profile]) { model in
            model.reconnectNow = { now }
            model.reconnectSleep = { _ in try await Task.sleep(for: .seconds(3600)) }
        }
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        #expect(await h.model.setReconnectAutomatically(true, for: profile.id) == nil)
        guard case .started(let attempt)? = await h.model.connect(profile.id) else {
            Issue.record("no attempt was started")
            return
        }
        #expect(await eventually { h.engine.session(attempt) != nil })
        let session = try #require(h.engine.session(attempt))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await h.wait(profile.id, for: .connected(attempt)))
        session.emit(.failed(.gatewayUnreachable))
        #expect(await eventually { h.model.shownReconnect(profile.id)?.tryNumber == 1 })
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(Self.popover(.rows(rows), rows: rows), "reconnect-popover", appearance)
            try Self.write(ProfileDetailView(model: h.model, profile: profile, onEdit: {}), "reconnect-page", appearance,
                           size: NSSize(width: 560, height: 360))
            try Self.write(ProfileEditorView(editor: editor), "reconnect-editor", appearance, size: NSSize(width: 720, height: 1000))
        }
        await h.model.disconnect(profile.id)
    }

    @Test("client certificate card, warning and row in each expiry state")
    func certificates() throws {
        typealias T = PopoverDisplayTests
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "UTC"))
        let now = try Date("2026-12-29T12:00:00Z", strategy: .iso8601)
        func details(days: Double?, name: String? = "alex@example.com") throws -> ClientIdentityDetails {
            try #require(ClientIdentityDetails(name: name, expires: days.map { now.addingTimeInterval($0 * 86_400) }))
        }
        let states: [(String, CertificateCardDisplay.Details?, CertificateStatus)] = [
            ("Soon", .known(try details(days: 41)), .saved),
            ("Valid", .known(try details(days: 400)), .saved),
            ("Today", .known(try details(days: 0.1)), .imported),
            ("Expired", .known(try details(days: -3)), .saved),
            ("No name", .known(try details(days: 400, name: nil)), .saved),
            ("No date", .known(try details(days: nil)), .saved),
            ("Not saved", .notSaved(try details(days: 41)), .saved),
            ("Unreadable", .unreadable, .imported),
            ("Not available", .missing, .saved),
            ("None", nil, .none),
        ]
        let cards = VStack(alignment: .leading, spacing: 12) {
            ForEach(states, id: \.0) { _, details, status in
                CertificateCardText(display: CertificateCardDisplay(
                    status: status, details: details, now: now, calendar: calendar))
                    .padding(14).frame(width: 480, alignment: .leading).editorCard()
            }
        }.padding(16)
        let warnings = try [41, 1, 0.1, -3].map {
            let expiry = ClientIdentityExpiry(try details(days: $0), now: now, calendar: calendar)
            return try #require(expiry.warning(in: calendar.timeZone))
        }
        let rows = warnings.map { T.row(.disconnected, .connect, name: "Work VPN", warning: $0) }
            + [T.row(.failed(.authenticationRejected), .connect, name: "Rejected", warning: warnings[3])]
        let pages = VStack(alignment: .leading, spacing: 12) {
            ForEach(warnings.indices, id: \.self) { CertificateWarningView(warning: warnings[$0]) }
        }.padding(16)
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(cards, "certificate-cards", appearance)
            try Self.write(pages, "certificate-page-warning", appearance)
            try Self.write(Self.popover(.rows(rows), rows: rows), "certificate-popover", appearance)
        }
    }

    @Test("the editor and the profile page with a certificate that expires soon, and Show details")
    func certificateScreens() async throws {
        let identity = ClientIdentityID()
        let profile = try VPNProfile(
            displayName: "Work VPN", backend: .openConnect, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectSettings(
                engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
                serverPins: [ServerPin(rawValue: OpenConnectEditorTests.pin)!], clientIdentityID: identity)))
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let now = try Date("2026-12-29T12:00:00Z", strategy: .iso8601)
        h.model.certificateDate = { now }
        h.model.refreshCertificateExpiry()
        let asking = ProfileEditor(model: h.model, mode: .edit(profile.id))
        asking.requestCertificateDetails()
        let size = NSSize(width: 720, height: 760)
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(ProfileEditorView(editor: asking, tab: .signInAndTrust), "certificate-show-details", appearance, size: size)
        }
        h.model.certificateDetails = [identity: try #require(ClientIdentityDetails(
            name: "alex@example.com", expires: now.addingTimeInterval(41 * 86_400)))]
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(ProfileEditorView(editor: editor, tab: .signInAndTrust), "certificate-editor", appearance, size: size)
            try Self.write(ProfileDetailView(model: h.model, profile: profile, onEdit: {}), "certificate-page", appearance,
                           size: NSSize(width: 560, height: 360))
        }
    }

    @Test("menu bar icon kinds")
    func icons() throws {
        let strip = HStack(spacing: 24) {
            ForEach(MenuBarIconDisplay.Kind.allCases, id: \.self) { Image(nsImage: MenuBarIcon.image($0)) }
        }.padding(12)
        for appearance in [NSAppearance.Name.aqua, .darkAqua] { try Self.write(strip, "menubar-icons", appearance) }
    }

    @Test("menu bar letters, plain and tinted, and the editor's field")
    func letters() async throws {
        typealias T = PopoverDisplayTests
        func up(_ name: String) -> PopoverRowDisplay { T.row(.connected(T.attempt), .disconnect, name: name) }
        let form = try GatewayChallengeUITests.form()
        let asking = T.row(.waitingForAuthentication(T.attempt, .engineChallenge(form)), .cancel, name: "Client Portal")
        let off = T.row(.disconnected, .connect, name: "Work VPN")
        let failed = T.row(.failed(.gatewayUnreachable), .connect, name: "Staging")
        let states: [[PopoverRowDisplay]] = [
            [off], [up("Work VPN")], [up("Work VPN"), up("Lab")], [up("Work VPN"), asking], [up("Work VPN"), failed],
            [up("Work VPN"), up("Web"), up("Lab")], ["Work VPN", "Lab", "Client", "Web", "Home"].map(up), [up("🚀")],
        ]
        let strip = VStack(alignment: .leading, spacing: 14) {
            ForEach(states.indices, id: \.self) { index in
                HStack(spacing: 20) {
                    ForEach([0, 1], id: \.self) { failed in
                        Image(nsImage: MenuBarIcon.image(MenuBarIconDisplay(storeStatus: .ready, rows: states[index], failedChecks: failed)))
                            .frame(width: 130, alignment: .leading)
                    }
                }
            }
        }.padding(12).frame(width: 310, alignment: .leading)
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(strip, "menubar-letters", appearance)
            try Self.write(strip.foregroundStyle(.teal), "menubar-letters-tinted", appearance)
        }

        let work = try UIFixtures.profile("Work VPN"), web = try UIFixtures.profile("Web")
        let h = try await UIHarness.make(profiles: [work, web])
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(await h.model.setMenuBarLabel("W", for: work.id) == nil)
        let editor = ProfileEditor(model: h.model, mode: .edit(web.id))
        let refused = ProfileEditor(model: h.model, mode: .edit(web.id))
        refused.typedMenuBarLabel = "w"
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            let size = NSSize(width: 720, height: 680)
            try Self.write(ProfileEditorView(editor: editor), "letter-editor", appearance, size: size)
            try Self.write(ProfileEditorView(editor: refused), "letter-editor-refused", appearance, size: size)
        }
    }

    @Test("the editor's Routes and DNS tab: before a report, filled in, with mistakes, with only the user's own, during a connection, with a hint about the local network, and in the smallest window")
    func routesTab() async throws {
        let profile = try VPNProfile(
            displayName: "Work VPN", backend: .openConnect, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectEditorTests.settings()))
        let h = try await UIHarness.make(
            profiles: [profile], attachedNetworks: { ["198.51.100.0/24", "203.0.113.0/27"].compactMap(IPPrefix.init(rawValue:)) })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let small = NSSize(width: 620, height: 480)
        func editor() -> ProfileEditor { ProfileEditor(model: h.model, mode: .edit(profile.id)) }
        func fill(_ editor: ProfileEditor) {
            for route in ["198.51.100.0/24", "203.0.113.0/26"] { editor.typedRoute = route; editor.addTypedRoute() }
            for name in ["work.example.com", "apps.example.net"] { editor.typedDomain = name; editor.addTypedDomain() }
            editor.typedServer = "198.51.100.53"
            editor.addTypedServer()
        }
        func write(_ editor: ProfileEditor, _ name: String, _ size: NSSize = NSSize(width: 720, height: 1500)) throws {
            for appearance in [NSAppearance.Name.aqua, .darkAqua] {
                try Self.write(ProfileEditorView(editor: editor, tab: .routes), name, appearance, size: size)
            }
        }
        try write(editor(), "routes-tab-empty")
        var details = RuntimeConnectionDetails(attemptID: AttemptID())
        details.metadata = try ConnectionDetailsUITests.metadata()
        h.model.connectionDetails[profile.id] = details
        let filled = editor()
        fill(filled)
        #expect(filled.fieldErrors.isEmpty && filled.draft.addedRoutes.count == 2 && filled.addedNames.count == 2)
        try write(filled, "routes-tab-filled")
        try write(filled, "routes-tab-small", small)
        let off = editor()
        for row in off.routesDisplay.rows { off.setCarried(false, row.route) }
        #expect(!off.routesDisplay.rows.isEmpty && off.routesDisplay.rows.allSatisfy { $0.offMeaning != nil })
        try write(off, "routes-tab-off")
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(InfoText(paragraphs: off.routesDisplay.routesInfo), "routes-tab-info", appearance, size: NSSize(width: 340, height: 300))
        }
        let wrong = editor()
        wrong.typedRoute = "vpn.example.com"
        wrong.addTypedRoute()
        wrong.typedDomain = "printer.local"
        wrong.addTypedDomain()
        wrong.typedServer = "server"
        wrong.addTypedServer()
        #expect(wrong.fieldErrors.count == 3)
        try write(wrong, "routes-tab-mistakes")
        let own = editor()
        fill(own)
        own.usesGatewayRoutes = false
        own.usesGatewayNames = false
        try write(own, "routes-tab-own")
        h.model.runtimeStates[profile.id] = .connected(AttemptID())
        let connected = editor()
        fill(connected)
        #expect(connected.appliesOnNextConnect && !connected.needsConfiguration)
        try write(connected, "routes-tab-connected")
        try write(connected, "routes-tab-connected-small", small)
        // The gateway's other names: one ticked, one each with a warning and a reason.
        let attempt = AttemptID()
        var sent = RuntimeConnectionDetails(attemptID: attempt)
        sent.metadata = try OfferedNamesTests.metadata(["work.example.com", "branch.example.net", "co.uk", "vpn.first.example"], more: true)
        h.model.runtimeStates[profile.id] = .connected(attempt)
        h.model.connectionDetails[profile.id] = sent
        let offered = editor()
        offered.setOffered(true, try #require(DNSDomain(rawValue: "work.example.com")))
        #expect(offered.offeredNames?.rows.filter(\.isChosen).count == 1)
        try write(offered, "routes-tab-offered")
        try write(offered, "routes-tab-offered-small", small)
    }
}
