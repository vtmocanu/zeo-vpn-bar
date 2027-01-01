import AppKit
import Foundation
import PrivilegedIPC
import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #42: writes the main window's cards and pages as images, for the
/// comparison with the design mock. Runs only when asked, like
/// ``PopoverRenderTests``; it launches no app and reads no real store. The
/// delete question is drawn by macOS and is not covered here.
@Suite("Main window images", .enabled(if: renderDirectory != nil))
@MainActor
struct MainWindowRenderTests {
    private typealias T = PopoverDisplayTests
    private typealias C = StatusCardDisplayTests
    private static let longName = "Client portal for the northern region, second data centre and test systems"

    /// Draws the window's content after SwiftUI has applied `select`.
    static func writeWindow(
        _ model: AppModel, _ name: String, size: NSSize, select: ProfileID? = nil
    ) async throws {
        try await writeWindow(MainWindowView(model: model), name, size: size) {
            if let select { model.requestWindow(.profile(select)) }
        } until: { model.windowRequest == nil }
    }

    static func writeWindow(
        _ view: some View, _ name: String, size: NSSize,
        prepare: () -> Void = {}, until ready: @escaping @MainActor () -> Bool = { true }
    ) async throws {
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.appearance = NSAppearance(named: appearance)
            window.contentView = host
            window.setContentSize(size)
            defer { window.close() }
            prepare()
            #expect(await eventually { host.layoutSubtreeIfNeeded(); return ready() })
            try await Task.sleep(for: .milliseconds(500))
            host.layoutSubtreeIfNeeded()
            let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
            host.cacheDisplay(in: host.bounds, to: bitmap)
            let data = try #require(bitmap.representation(using: .png, properties: [:]))
            let suffix = appearance == .darkAqua ? "dark" : "light"
            try data.write(to: URL(fileURLWithPath: try #require(renderDirectory)).appendingPathComponent("\(name)-\(suffix).png"))
        }
    }

    private static func column(_ cards: [StatusCardDisplay]) -> some View {
        VStack(spacing: 14) {
            ForEach(Array(cards.enumerated()), id: \.offset) { _, card in
                StatusCardView(display: card, perform: { _ in }, retryTitle: { Text(verbatim: card.title + ", in 5 s") }, content: {})
            }
        }
        .padding(16)
    }

    @Test("status card in every state, at a normal and at a narrow width")
    func cards() throws {
        let a = T.attempt
        let form = try GatewayChallengeUITests.form()
        let live = [
            try C.card(.connecting(a), .cancel),
            try C.card(.waitingForAuthentication(a, .credentials([T.slot])), .cancel),
            try C.card(.waitingForAuthentication(a, .engineChallenge(form)), .cancel),
            try C.card(.waitingForCredentialAccess(a), .cancel),
            try C.card(.finalizingCredentials(a), .cancel),
            try C.card(.connectedWithPersistenceWarning(a, slots: [T.slot: -25308]), .disconnect),
            try C.card(.connected(a), .disconnect, reconnecting: true),
        ]
        let ended = [
            try C.card(.disconnecting(a), .unavailable(.busy)),
            try C.card(.cleanupPending(T.lease), .connect),
            try C.card(.failed(.authenticationRejected), .connect, offersReplacement: true),
            try C.card(.failed(.pinMismatch), .connect),
            try C.card(.failed(.gatewayUnreachable), .connect, reconnect: .waiting(number: 1, next: .now)),
            try C.card(.failed(.gatewayUnreachable), .connect, reconnect: .stopped(.policy(.triesUsed))),
            try C.card(.failed(.userCancelled), .connect),
            try C.card(.disconnected, .notInstalled(.openVPN)),
            try C.card(.disconnected, .unavailable(.helperNotReady)),
            try C.card(.cleanupPending(T.lease), .unavailable(.ownCleanupOpen)),
            try C.card(.disconnected, .unavailable(.waitsForCleanup(["Work VPN"]))),
            try C.card(.disconnected, .connect),
        ]
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            for width in [560, 360] as [CGFloat] {
                try PopoverRenderTests.write(Self.column(live).frame(width: width), "cards-live-\(Int(width))", appearance)
                try PopoverRenderTests.write(Self.column(ended).frame(width: width), "cards-ended-\(Int(width))", appearance)
            }
        }
    }

    @Test("window with a connected and a failed profile")
    func connectedAndFailed() async throws {
        let work = try UIFixtures.profile("Work VPN")
        let staging = try UIFixtures.profile("Staging")
        let h = try await M8UIHarness.make(profiles: [work, staging, try UIFixtures.profile("Lab")])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        func session(_ profile: VPNProfile) async throws -> (AttemptID, M8EngineSession) {
            guard case .started(let attempt)? = await h.model.connect(profile.id) else { throw CancellationError() }
            #expect(await eventually { h.engine.session(attempt) != nil })
            return (attempt, try #require(h.engine.session(attempt)))
        }
        let (attempt, up) = try await session(work)
        up.emit(.authenticated)
        up.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        up.emit(.metadataReceived(try ConnectionDetailsUITests.metadata()))
        up.emit(.connected)
        #expect(await h.wait(work.id, for: .connected(attempt)))
        let (_, failing) = try await session(staging)
        failing.emit(.failed(.pinMismatch))
        #expect(await h.wait(staging.id, for: .failed(.pinMismatch)))
        try await Self.writeWindow(h.model, "window", size: NSSize(width: 960, height: 960), select: work.id)
        try await Self.writeWindow(h.model, "window-failed", size: NSSize(width: 960, height: 560), select: staging.id)
        try await Self.writeWindow(h.model, "window-small", size: NSSize(width: 680, height: 440), select: work.id)
        await h.model.disconnect(work.id)
    }

    @Test("smallest window with many profiles and long names")
    func manyProfiles() async throws {
        let first = try UIFixtures.profile(Self.longName)
        let many = try [first] + (2...30).map { try UIFixtures.profile("Profile \($0)") }
        let h = try await UIHarness.make(profiles: many)
        try await Self.writeWindow(h.model, "window-many", size: NSSize(width: 680, height: 440), select: first.id)
    }

    @Test("setup page for the helper states, in the default and the smallest window")
    func setup() async throws {
        let states: [(String, HelperObservation)] = [
            ("ready", FixedHelperStatusSource.ready),
            ("not-installed", HelperObservation(registration: .notRegistered, probe: nil)),
            ("approval", HelperObservation(registration: .requiresApproval, probe: nil)),
            ("not-included", HelperObservation(registration: nil, probe: nil)),
        ]
        for (name, observation) in states {
            let model = try await UIHarness.make(helperObservation: observation).model
            #expect(model.showsSetup)
            try await Self.writeWindow(model, "setup-" + name, size: NSSize(width: 960, height: 760))
            try await Self.writeWindow(model, "setup-" + name + "-small", size: NSSize(width: 680, height: 440))
        }
        // Narrower than the window allows, so that the choices wrap.
        let narrow = SetupView(model: try await UIHarness.make().model) { _ in }
        try await Self.writeWindow(narrow, "setup-narrow", size: NSSize(width: 460, height: 900))
    }

    @Test("Helper page in every state, the notice on a profile's page, and the recovery pages")
    func helperAndRecovery() async throws {
        let profile = try UIFixtures.profile("Work VPN")
        let model = try await UIHarness.make(profiles: [profile]).model
        let states: [(String, HelperStatus)] = [
            ("ready", .ready(activeLeaseCount: 1)), ("not-installed", .notInstalled), ("approval", .approvalRequired),
            ("paused", .paused), ("not-responding", .notResponding), ("incompatible", .incompatible), ("outdated", .outdated(activeLeaseCount: 1)),
            ("untrusted", .unreachableOrUntrusted), ("unavailable", .unavailable), ("not-included", .notIncludedInThisBuild),
            ("removing", .removing), ("removal-incomplete", .removalIncomplete(profiles: [profile.id])),
            ("removal-attention", .removalNeedsAttention(.retryLimitReached)),
        ]
        for (name, status) in states {
            model.helperStatus = status
            try await Self.writeWindow(ScrollView { HelperPageView(model: model).padding() }, "helper-" + name, size: NSSize(width: 620, height: 340))
        }
        model.helperStatus = .paused
        model.runtimeStates[profile.id] = CleanupHoldTests.owed()
        try await Self.writeWindow(ScrollView { HelperPageView(model: model).padding() }, "helper-waiting", size: NSSize(width: 620, height: 340))
        model.runtimeStates[profile.id] = .disconnected
        model.helperStatus = .approvalRequired
        try await Self.writeWindow(model, "helper-notice", size: NSSize(width: 960, height: 560), select: profile.id)
        try await Self.writeWindow(model, "helper-notice-small", size: NSSize(width: 680, height: 440), select: profile.id)

        let damaged: [(String, [String])] = [("profiles", ["profiles.json"]), ("both", ["profiles.json", "cleanup-manifest.json"]),
                                             ("cleanup", ["cleanup-manifest.json"])]
        for (name, files) in damaged {
            let h = try await UIHarness.make(beforeLoad: { directory in
                for file in files { try Data("{".utf8).write(to: directory.appendingPathComponent(file)) }
            })
            try await Self.writeWindow(h.model, "recovery-" + name, size: NSSize(width: 960, height: 760))
            try await Self.writeWindow(h.model, "recovery-" + name + "-small", size: NSSize(width: 680, height: 440))
        }
        let blocks = VStack(alignment: .leading, spacing: 16) {
            RecoveryBlockView(block: .profiles(reason: "The file is not valid.", newerVersion: nil, backupAvailable: true,
                                               canRestore: true, cleanupInRecovery: false)) { _ in }
            RecoveryBlockView(block: .profiles(reason: "", newerVersion: 9, backupAvailable: false,
                                               canRestore: false, cleanupInRecovery: false)) { _ in }
            RecoveryBlockView(block: .unreadable("The file could not be opened.")) { _ in }
            if let copy = RecoveryBlock.retainedCopy(profiles: true, cleanupRecords: true) { RecoveryBlockView(block: copy) { _ in } }
        }
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try PopoverRenderTests.write(blocks.padding().frame(width: 640), "recovery-blocks", appearance)
        }
    }

    /// The sidebar list does not draw its text and selection colours offscreen,
    /// so its rows are drawn here on plain backgrounds.
    @Test("sidebar rows, normal and selected")
    func sidebarRows() throws {
        let a = T.attempt
        let states: [(String, ProfileRuntimeState)] = [
            ("Work VPN", .connected(a)), ("Staging", .failed(.pinMismatch)), ("Lab", .disconnected),
            ("Client Portal", .connecting(a)), (Self.longName, .waitingForCredentialAccess(a)),
        ]
        let rows = VStack(alignment: .leading, spacing: 4) {
            ForEach([false, true], id: \.self) { selected in
                ForEach(states, id: \.0) { name, state in
                    SidebarRowView(name: name, status: ProfileStatusDisplay(state, details: nil), mayBePendingDeletion: false)
                        .padding(.horizontal, 8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .foregroundStyle(selected ? Color.white : Color.primary)
                        .background(selected ? Color.accentColor : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                        .environment(\.backgroundProminence, selected ? .increased : .standard)
                }
            }
        }
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try PopoverRenderTests.write(rows.padding(10).frame(width: 230), "sidebar-rows", appearance)
        }
    }

    /// The control for the window images: a plain system list in the same
    /// window, with one selected row and no colours of ours. What looks wrong
    /// here too comes from drawing offscreen.
    @Test("plain sidebar list, for comparison")
    func plainSidebar() async throws {
        let list = NavigationSplitView {
            List(selection: .constant(Optional(1))) {
                Section("Rows") {
                    ForEach(1..<4) { row in
                        VStack(alignment: .leading) {
                            Text(verbatim: "Row \(row)")
                            Text("Secondary").font(.caption).foregroundStyle(.secondary)
                        }
                        .tag(row)
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 230, max: 340)
        } detail: { Text("Detail") }
        try await Self.writeWindow(list, "plain-sidebar", size: NSSize(width: 680, height: 472))
    }

    /// The last two states are set by hand; nothing connects for them.
    @Test("profile page with a password prompt, a question from the server and an owed cleanup")
    func prompts() async throws {
        let profile = try UIFixtures.profile("Client Portal")
        let prompting = try await UIHarness.make(profiles: [profile])
        await prompting.model.connect(profile.id)
        #expect(await prompting.awaitState(profile.id) { $0.isPrompting })
        let states: [(String, ProfileRuntimeState)] = [
            ("page-question", .waitingForAuthentication(T.attempt, .engineChallenge(try GatewayChallengeUITests.form()))),
            ("page-cleanup", .cleanupPending(T.lease)),
        ]
        let staged = try await UIHarness.make(profiles: [profile])
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            for width in [560, 400] as [CGFloat] {
                let size = NSSize(width: width, height: 520)
                try PopoverRenderTests.write(ProfileDetailView(model: prompting.model, profile: profile, onEdit: {}).padding(),
                                             "page-password-\(Int(width))", appearance, size: size)
                for (name, state) in states {
                    staged.model.runtimeStates[profile.id] = state
                    try PopoverRenderTests.write(ProfileDetailView(model: staged.model, profile: profile, onEdit: {}).padding(),
                                                 "\(name)-\(Int(width))", appearance, size: size)
                }
            }
        }
        await prompting.model.disconnect(profile.id)
    }

    @Test("pending deletion page")
    func pendingDeletion() throws {
        let row = PendingDeletion(id: ProfileID(rawValue: "00000000-0000-4000-8000-000000000031")!, name: "Lab", steps: [
            PendingCleanupStep(kind: .credentials, status: .completed),
            PendingCleanupStep(kind: .clientIdentity, status: .pending),
            PendingCleanupStep(kind: .helperLease, status: .failed(retryable: false, code: CleanupFailureCode.conflict.rawValue)),
        ])
        let model = AppModel(dependencies: AppComposition.make(profileStorePaths: ProfileStorePaths(baseDirectory: UIFixtures.makeBase())))
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try PopoverRenderTests.write(PendingDeletionView(model: model, row: row).padding().frame(width: 560), "pending-deletion", appearance)
        }
    }
}
