import AppKit
import Foundation
import PrivilegedIPC
@testable import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

@MainActor
private final class TestClock {
    var now: Date
    var calendar = Calendar(identifier: .gregorian)

    init(_ now: Date, zone: String = "UTC") {
        self.now = now
        calendar.timeZone = TimeZone(identifier: zone)!
    }
}

private func date(_ text: String) -> Date { try! Date(text, strategy: .iso8601) }

private func details(_ expires: String?, name: String? = "alex@example.com") -> ClientIdentityDetails {
    ClientIdentityDetails(name: name, expires: expires.map(date))!
}

@Suite("Client certificate expiry")
struct ClientIdentityExpiryTests {
    private static func expiry(_ expires: String, _ now: String, zone: String = "UTC") -> ClientIdentityExpiry {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: zone)!
        return ClientIdentityExpiry(details(expires), now: date(now), calendar: calendar)
    }

    @Test("warns from 45 calendar days, and expires at the exact time")
    func boundaries() {
        let end = "2027-02-08T12:00:00Z"
        #expect(Self.expiry(end, "2026-12-24T23:59:59Z") == .valid(until: date(end)))
        #expect(Self.expiry(end, "2026-12-25T00:00:00Z") == .expires(inDays: 45, on: date(end)))
        #expect(Self.expiry(end, "2027-02-07T23:59:59Z") == .expires(inDays: 1, on: date(end)))
        #expect(Self.expiry(end, "2027-02-08T00:00:00Z") == .expiresToday)
        #expect(Self.expiry(end, "2027-02-08T11:59:59Z") == .expiresToday)
        #expect(Self.expiry(end, end) == .expired(on: date(end)))
        #expect(!Self.expiry(end, "2026-12-24T23:59:59Z").warns)
        #expect(Self.expiry(end, "2026-12-25T00:00:00Z").warns && Self.expiry(end, end).warns)
        #expect(ClientIdentityExpiry(nil, now: date(end), calendar: .current) == .unknown)
        #expect(ClientIdentityExpiry(details(nil), now: date(end), calendar: .current) == .unknown)
        #expect(!ClientIdentityExpiry.unknown.warns)
    }

    @Test("days follow the calendar across a daylight saving change and between time zones")
    func calendars() {
        // The night of 28 March 2027 has 23 hours in this zone.
        #expect(Self.expiry("2027-03-28T10:00:00Z", "2027-03-27T22:30:00Z", zone: "Europe/Paris")
            == .expires(inDays: 1, on: date("2027-03-28T10:00:00Z")))
        #expect(Self.expiry("2027-03-29T10:00:00Z", "2027-03-27T12:00:00Z", zone: "Europe/Paris")
            == .expires(inDays: 2, on: date("2027-03-29T10:00:00Z")))
        let end = "2027-02-08T02:00:00Z", now = "2027-02-07T23:00:00Z"
        #expect(Self.expiry(end, now) == .expires(inDays: 1, on: date(end)))
        #expect(Self.expiry(end, now, zone: "America/New_York") == .expiresToday)
    }

    @Test("a notice fits from 45 days, the second from 7, and none from the expiry on")
    func notice() {
        let end = "2027-02-08T12:00:00Z"
        #expect(Self.expiry(end, "2026-12-24T23:59:59Z").notice == nil)
        #expect(Self.expiry(end, "2026-12-25T00:00:00Z").notice == .soon)
        #expect(Self.expiry(end, "2027-01-31T23:59:59Z").notice == .soon)
        #expect(Self.expiry(end, "2027-02-01T00:00:00Z").notice == .withinWeek)
        #expect(Self.expiry(end, "2027-02-08T11:59:59Z").notice == .withinWeek)
        #expect(Self.expiry(end, end).notice == nil && ClientIdentityExpiry.unknown.notice == nil)
    }

    @Test("the card names only the expiry; a warning elsewhere names the certificate")
    func texts() throws {
        let zone = try #require(TimeZone(identifier: "UTC"))
        let end = date("2027-02-08T12:00:00Z")
        let cases: [(ClientIdentityExpiry, String?, String?)] = [
            (.unknown, nil, nil),
            (.valid(until: end), "Expires on 8 February 2027", nil),
            (.expires(inDays: 41, on: end), "Expires in 41 days, on 8 February 2027",
             "Client certificate expires in 41 days, on 8 February 2027"),
            (.expires(inDays: 1, on: end), "Expires in 1 day, on 8 February 2027",
             "Client certificate expires in 1 day, on 8 February 2027"),
            (.expiresToday, "Expires today", "Client certificate expires today"),
            (.expired(on: end), "Expired on 8 February 2027", "Client certificate expired on 8 February 2027"),
        ]
        for (expiry, text, warning) in cases {
            #expect(expiry.text(in: zone) == text)
            #expect(expiry.warning(in: zone) == warning)
        }
    }

    @Test("the card for each kind of details")
    func card() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        func card(_ details: CertificateCardDisplay.Details?, _ status: CertificateStatus = .saved, canRead: Bool = true) -> CertificateCardDisplay {
            CertificateCardDisplay(status: status, details: details, canReadDetails: canRead,
                                   now: date("2026-12-29T12:00:00Z"), calendar: calendar)
        }
        let soon = card(.known(details("2027-02-08T12:00:00Z")))
        #expect(soon.title == "alex@example.com" && soon.warns && !soon.offersDetails && soon.note == nil)
        #expect(soon.status == CertificateStatus.saved.text)
        #expect(soon.expiry == "Expires in 41 days, on 8 February 2027")
        let nameless = card(.known(details("2030-01-01T00:00:00Z", name: nil)))
        #expect(nameless.title == "Client certificate" && !nameless.warns)
        let undated = card(.known(details(nil)))
        #expect(undated.expiry == "Expiry date not available" && !undated.warns && !undated.offersDetails)
        let missing = card(.missing)
        #expect(missing.title == "Client certificate" && missing.expiry == "Details not available" && missing.offersDetails)
        #expect(!card(.missing, canRead: false).offersDetails)
        #expect(!card(.missing, .chosen(fileName: "new.p12", replacing: true)).offersDetails)
        let unreadable = card(.unreadable)
        #expect(unreadable.expiry == CertificateCardDisplay.unreadable && !unreadable.offersDetails)
        #expect(card(.notSaved(details("2027-02-08T12:00:00Z"))).note == CertificateCardDisplay.notSavedNote)
        let none = card(nil, .none)
        #expect(none.title == nil && none.expiry == nil && !none.offersDetails)
        #expect(card(.known(details(nil, name: "a\u{202E}b"))).title == "a\u{FFFD}b")
    }
}

/// PRD #56: the warnings and Show details through the real model and store.
@Suite("Client certificate details in the app", .timeLimit(.minutes(1)))
@MainActor
struct ClientCertificateDetailsTests {
    @MainActor
    struct World {
        let paths: ProfileStorePaths
        let model: AppModel
        fileprivate let clock: TestClock
        let delays = HeldDelays()
        /// Its own, so a notice another test posts cannot restart this timer.
        let notices = NotificationCenter()
        let profile: VPNProfile
        let identity: ClientIdentityID

        var warning: String? { model.certificateWarning(for: profile) }

        func cleanUp() {
            delays.release()
            try? FileManager.default.removeItem(at: paths.baseDirectory)
        }

        func editor() -> ProfileEditor { ProfileEditor(model: model, mode: .edit(profile.id)) }
    }

    private struct Validator: ClientIdentityValidating {
        var isAvailable = true
        var result: Result<ClientIdentityDetails?, ClientIdentityError>
        func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
            try result.get()
        }
    }

    /// A saved profile whose certificate copy holds `stored`.
    static func world(
        stored: ClientIdentityDetails?, now: String = "2026-12-29T12:00:00Z",
        validator: any ClientIdentityValidating = SystemClientIdentityValidator(),
        storage: ClientIdentityDetailsStorage = ClientIdentityDetailsStorage(), delivery: FakeDelivery? = nil,
        helper: (any HelperLeaseService)? = nil
    ) async throws -> World {
        let paths = AccFixtures.temporaryPaths()
        let identity = ClientIdentityID()
        let profile = try VPNProfile(
            displayName: "Profile A", backend: .openConnect, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectSettings(
                engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
                serverPins: [ServerPin(rawValue: OpenConnectEditorTests.pin)!], clientIdentityID: identity))
        )
        try await AccFixtures.seed(paths, profiles: [profile])
        try FileManager.default.createDirectory(at: paths.identitiesDirectory, withIntermediateDirectories: true)
        try Data([1, 2, 3]).write(to: paths.identityFile(identity))
        if let stored {
            let file = open(paths.identityFile(identity).path, O_RDONLY)
            defer { close(file) }
            try #require(ClientIdentityDetailsStorage().write(stored, file))
        }
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(),
                                 identityValidator: validator, detailsStorage: storage)
        let (_, model) = ClientIdentityUITests.observedModel(paths: paths, store: store, notifications: delivery, helper: helper)
        let clock = TestClock(date(now))
        let w = World(paths: paths, model: model, clock: clock, profile: profile, identity: identity)
        #expect(model.certificateNotices === NotificationCenter.default, "the app listens where the system posts")
        model.certificateNotices = w.notices
        model.certificateDate = { clock.now }
        model.certificateCalendar = { clock.calendar }
        let start = ContinuousClock.now
        model.certificateInstant = { start }
        model.certificateSleep = { [delays = w.delays] in await delays.sleep(start.duration(to: $0)) }
        await model.start()
        return w
    }

    @Test("the saved certificate's warning is on the row and changes nothing else")
    func warnings() async throws {
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"))
        defer { w.cleanUp() }
        let text = "Client certificate expires in 41 days, on 8 February 2027"
        #expect(w.warning == text)
        let row = try #require(w.model.popoverRows.first)
        let icon = w.model.menuBarIcon, control = w.model.connectControl(for: w.profile)
        #expect(row.warning == text)
        #if ZEOVPN_ROUTE_SLICE
        // Cleanup an ended attempt still owes comes first, on its own line.
        var ended = RuntimeConnectionDetails.empty
        ended.endedNetwork = EndedNetworkSummary(attemptID: AttemptID(), report: nil, cleanupConfirmed: false)
        w.model.connectionDetails[w.profile.id] = ended
        #expect(w.model.popoverRows.first?.warning == "Route cleanup not confirmed\n" + text)
        // While connected, a local network with the same addresses has that place.
        let attempt = AttemptID()
        var connected = RuntimeConnectionDetails(attemptID: attempt)
        connected.network = try EngineNetworkReport(
            installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
            skipped: [.init(prefix: try #require(IPPrefix(rawValue: "198.51.100.0/24")), reason: .localNetwork)],
            skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil)
        let before = w.model.runtimeStates[w.profile.id]
        w.model.runtimeStates[w.profile.id] = .connected(attempt)
        w.model.connectionDetails[w.profile.id] = connected
        #expect(w.model.popoverRows.first?.warnings == [RouteReportDisplay.partlyLocal, text])
        w.model.runtimeStates[w.profile.id] = before
        w.model.connectionDetails[w.profile.id] = nil
        #endif

        w.clock.now = date("2026-11-01T12:00:00Z")
        w.model.refreshCertificateExpiry()
        let quiet = try #require(w.model.popoverRows.first)
        #expect(quiet.warning == nil)
        #expect(quiet.mark == row.mark && quiet.line == row.line && quiet.primary == row.primary && quiet.secondary == row.secondary)
        #expect(w.model.menuBarIcon == icon && w.model.connectControl(for: w.profile) == control)

        // Beside a sign-in failure both are shown.
        w.clock.now = date("2027-03-01T12:00:00Z")
        w.model.refreshCertificateExpiry()
        w.model.runtimeStates[w.profile.id] = .failed(.authenticationRejected)
        let failed = try #require(w.model.popoverRows.first)
        #expect(failed.warning == "Client certificate expired on 8 February 2027" && failed.mark == .failed)
        #expect(w.model.connectControl(for: w.profile) == control)
    }

    /// What another start of the app would read.
    private static func stored(_ w: World) async throws -> CertificateNotice? {
        let store = ProfileStore(paths: w.paths, migrators: [])
        try await store.load()
        return await store.localPreferences.certificateNotice(of: w.profile.id)
    }

    /// Waits until that notice is in the file; the app writes it on its own.
    private static func isStored(_ w: World, _ stage: CertificateNotice.Stage) async throws -> Bool {
        for _ in 0..<2000 {
            if try await stored(w) == CertificateNotice(certificate: w.identity, stage: stage) { return true }
            try await Task.sleep(for: .milliseconds(5))
        }
        return false
    }

    private static let soon = "A VPN's client certificate expires soon"
    private static let week = "A VPN's client certificate expires within 7 days"

    @Test("the notices follow the date, are stored once the system took them, and none is new on the last day")
    func notificationStages() async throws {
        let delivery = FakeDelivery()
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-24T12:00:00Z", delivery: delivery)
        defer { w.cleanUp() }
        #expect(delivery.questions == 0)
        for (now, title, stage) in [("2026-12-25T00:00:00Z", Self.soon, CertificateNotice.Stage.soon), ("2027-02-01T00:00:00Z", Self.week, .withinWeek)] {
            w.clock.now = date(now)
            w.model.refreshCertificateExpiry()
            #expect(await eventually { delivery.shown.values.map(\.title) == [title] })
            #expect(try await Self.isStored(w, stage))
        }
        w.clock.now = date("2027-02-08T00:00:00Z")
        w.model.refreshCertificateExpiry()
        #expect(delivery.shown.count == 1 && delivery.presented == 2)
        w.clock.now = date("2027-02-08T12:00:00Z")
        w.model.refreshCertificateExpiry()
        #expect(delivery.shown.isEmpty && delivery.presented == 2)
    }

    @Test("a launch posts what is due, except what an earlier run told and on the last day", arguments: [0, 1, 2])
    func notificationAtLaunch(kind: Int) async throws {
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-11-01T12:00:00Z")
        defer { w.cleanUp() }
        if kind == 1 {
            let store = ProfileStore(paths: w.paths, migrators: [])
            try await store.load()
            try await store.recordCertificateNotice(CertificateNotice(certificate: w.identity, stage: .soon), for: w.profile.id)
        }
        let delivery = FakeDelivery()
        let (_, model) = ClientIdentityUITests.observedModel(
            paths: w.paths, store: ProfileStore(paths: w.paths, migrators: []), notifications: delivery
        )
        model.certificateNotices = NotificationCenter()
        model.certificateDate = { date(kind == 2 ? "2027-02-08T08:00:00Z" : "2026-12-29T12:00:00Z") }
        model.certificateCalendar = { w.clock.calendar }
        await model.start()
        defer { model.certificateTimer?.cancel() }
        #expect(model.certificateWarning(for: w.profile) != nil)
        if kind == 0 {
            #expect(await eventually { delivery.shown.values.map(\.title) == [Self.soon] })
        } else {
            for _ in 0..<50 { await Task.yield() }
            #expect(delivery.questions == 0 && delivery.shown.isEmpty)
        }
    }

    @Test("a notice counts as told when the system showed it, and is due again after a quit when a hold kept it from being seen", arguments: [true, false])
    func notificationSuppressedThenQuit(isSuppressed: Bool) async throws {
        let delivery = FakeDelivery()
        (delivery.asksWhileAdding, delivery.isLate) = (false, true)
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-29T12:00:00Z", delivery: delivery)
        defer { w.cleanUp() }
        #expect(await eventually { delivery.shown.count == 1 })
        let id = try #require(delivery.shown.keys.first)
        if !isSuppressed {
            #expect(delivery.presentation?(id) == .alert)
            #expect(try await Self.isStored(w, .soon))
        }
        #expect(await w.model.notifications.hold())
        if isSuppressed { #expect(delivery.presentation?(id) == .nothing) }
        w.model.refreshCertificateExpiry()
        delivery.isLate = false
        for _ in 0..<20 { try await Task.sleep(for: .milliseconds(5)) }
        // As at the end of the app.
        AppControlEndpoint.shutDown(model: w.model, endpoint: nil)
        #expect(try await Self.stored(w)?.stage == (isSuppressed ? nil : .soon))
        #expect(delivery.presented == 1)
    }

    @Test("a notice is not stored while the system has not shown it, nor once it was withdrawn", arguments: [true, false])
    func notificationWaiting(isWithdrawn: Bool) async throws {
        let delivery = FakeDelivery()
        (delivery.asksWhileAdding, delivery.keepsWaiting) = (false, true)
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-29T12:00:00Z", delivery: delivery)
        defer { w.cleanUp() }
        #expect(await eventually { delivery.shown.count == 1 })
        for _ in 0..<20 { try await Task.sleep(for: .milliseconds(5)) }
        #expect(try await Self.stored(w) == nil)
        if isWithdrawn { _ = await w.model.setAppPreference(.notifyBeforeCertificateExpires, to: false) }
        #expect(await eventually { delivery.shown.isEmpty == isWithdrawn })
        delivery.keepsWaiting = false
        if isWithdrawn {
            for _ in 0..<20 { try await Task.sleep(for: .milliseconds(5)) }
            #expect(try await Self.stored(w) == nil)
        } else {
            #expect(try await Self.isStored(w, .soon))
        }
    }

    @Test("a notice that a hold removed before it was certain that it had been shown is not stored, and comes again after the hold", arguments: [true, false])
    func notificationJustBeforeHold(isWaiting: Bool) async throws {
        let delivery = FakeDelivery()
        (delivery.asksWhileAdding, delivery.isLate, delivery.keepsWaiting) = (false, !isWaiting, isWaiting)
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-29T12:00:00Z", delivery: delivery)
        defer { w.cleanUp() }
        #expect(await eventually { delivery.shown.count == 1 })
        #expect(await w.model.notifications.hold())
        #expect(delivery.shown.isEmpty)
        // Removed, so it does not wait any more.
        (delivery.isLate, delivery.keepsWaiting) = (false, false)
        for _ in 0..<20 { try await Task.sleep(for: .milliseconds(5)) }
        #expect(try await Self.stored(w) == nil)
        w.model.notifications.release()
        #expect(await eventually { delivery.shown.values.map(\.title) == [Self.soon] })
        #expect(try await Self.isStored(w, .soon))
        #expect(delivery.presented == 2)
    }

    @Test("a notice that the system asks about while a hold waits for its removal is not stored, and comes again after the hold")
    func notificationShownWhileRemoving() async throws {
        let delivery = FakeDelivery()
        (delivery.asksWhileAdding, delivery.keepsWaiting, delivery.removesAtOnce) = (false, true, false)
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-29T12:00:00Z", delivery: delivery)
        defer { w.cleanUp() }
        #expect(await eventually { delivery.shown.count == 1 })
        let id = try #require(delivery.shown.keys.first), clearings = delivery.clearings
        let holding = Task { await w.model.notifications.hold() }
        #expect(await eventually { delivery.clearings == clearings + 1 })
        #expect(delivery.presentation?(id) == .alert)
        (delivery.shown, delivery.keepsWaiting) = ([:], false)
        #expect(await holding.value)
        for _ in 0..<20 { try await Task.sleep(for: .milliseconds(5)) }
        #expect(try await Self.stored(w) == nil)
        w.model.notifications.release()
        #expect(await eventually { delivery.shown.values.map(\.title) == [Self.soon] })
        #expect(try await Self.isStored(w, .soon))
    }

    @Test("after the hold, that notice comes once and is stored")
    func notificationSuppressedThenReleased() async throws {
        let delivery = FakeDelivery()
        (delivery.asksWhileAdding, delivery.isLate) = (false, true)
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-29T12:00:00Z", delivery: delivery)
        defer { w.cleanUp() }
        #expect(await eventually { delivery.shown.count == 1 })
        let id = try #require(delivery.shown.keys.first)
        w.model.notifications.activate { _ in }
        #expect(await w.model.notifications.hold())
        #expect(delivery.presentation?(id) == .nothing)
        delivery.isLate = false
        w.model.notifications.release()
        #expect(await eventually { delivery.shown.values.map(\.title) == [Self.soon] })
        #expect(try await Self.isStored(w, .soon))
        w.model.refreshCertificateExpiry()
        for _ in 0..<50 { await Task.yield() }
        #expect(delivery.presented == 2)
    }

    @Test("a notice that waits for the permission when the last day begins is neither shown nor stored, whether the timer noticed or not", arguments: [true, false])
    func notificationAcrossMidnight(timerIsFirst: Bool) async throws {
        let delivery = FakeDelivery()
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-24T12:00:00Z", delivery: delivery)
        defer { w.cleanUp() }
        w.clock.now = date("2027-02-07T23:59:59Z")
        delivery.whileAsking = {
            w.clock.now = date("2027-02-08T00:00:00Z")
            if timerIsFirst { w.model.refreshCertificateExpiry() }
        }
        w.model.refreshCertificateExpiry()
        #expect(await eventually { w.model.notifications.permission == .allowed })
        for _ in 0..<50 { await Task.yield() }
        #expect(delivery.presented == 0)
        #expect(try await Self.stored(w) == nil)
    }

    @Test("a notice that was refused is not stored and comes with the next look at the date")
    func notificationRefused() async throws {
        let delivery = FakeDelivery()
        var given = 0
        delivery.accepts = false
        delivery.whileAdding = { given += 1 }
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), delivery: delivery)
        defer { w.cleanUp() }
        #expect(await eventually { given == 1 })
        for _ in 0..<50 { await Task.yield() }
        #expect(try await Self.stored(w) == nil)
        delivery.accepts = true
        w.model.refreshCertificateExpiry()
        #expect(await eventually { delivery.shown.count == 1 })
        #expect(try await Self.isStored(w, .soon))
    }

    @Test("the option posts what is due when it is turned on")
    func notificationOption() async throws {
        let delivery = FakeDelivery()
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-24T12:00:00Z", delivery: delivery)
        defer { w.cleanUp() }
        #expect(await w.model.setAppPreference(.notifyBeforeCertificateExpires, to: false) == nil)
        w.clock.now = date("2026-12-29T12:00:00Z")
        w.model.refreshCertificateExpiry()
        for _ in 0..<50 { await Task.yield() }
        #expect(delivery.questions == 0 && delivery.shown.isEmpty)
        #expect(await w.model.setAppPreference(.notifyBeforeCertificateExpires, to: true) == nil)
        #expect(await eventually { delivery.shown.count == 1 })
    }

    /// As the page's warning in a window in front of the user.
    private final class LineInSight: CertificateWarningProbe.LineView {
        override var isInSight: Bool { true }
    }

    @Test("a warning in sight takes the place of the notification and counts as told; another certificate's does not", arguments: [true, false])
    func notificationInSight(isCurrent: Bool) async throws {
        let delivery = FakeDelivery()
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-24T12:00:00Z", delivery: delivery)
        defer { w.cleanUp() }
        let line = LineInSight()
        line.content = .init(profileID: w.profile.id, certificate: isCurrent ? w.identity : ClientIdentityID(),
                             warning: "Client certificate expires in 45 days, on 8 February 2027")
        w.model.certificateLine = line
        w.clock.now = date("2026-12-25T00:00:00Z")
        w.model.refreshCertificateExpiry()
        #expect(w.warning == line.content?.warning)
        #expect(try await Self.isStored(w, .soon))
        #expect(delivery.questions == (isCurrent ? 0 : 1) && delivery.shown.count == (isCurrent ? 0 : 1))
        withExtendedLifetime(line) {}
    }

    /// Its recovery does not end before the test says so.
    private struct HeldHelper: HelperLeaseService {
        let held = HeldDelays()

        func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome { .failed(.unavailable) }
        func leaseRemove(profileID: ProfileID, leaseID: LeaseID, capability: borrowing LeaseCapability) async -> LeaseReleaseOutcome { .removed }
        func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
            await held.sleep(.zero)
            return .removed
        }
    }

    @Test("a notice on its way is given up when its profile is deleted, before the cleanup ends")
    func notificationDeleted() async throws {
        let delivery = FakeDelivery(), helper = HeldHelper()
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), now: "2026-12-24T12:00:00Z", delivery: delivery, helper: helper)
        defer { w.cleanUp() }
        try await w.model.profileStore.recordLeaseIntent(profileID: w.profile.id, operation: #require(OperationReference(uuid: UUID())))
        var deletion: Task<Void, Never>?
        delivery.whileAsking = {
            deletion = Task { await w.model.deleteProfile(w.profile.id) }
            #expect(await eventually { helper.held.requested.count == 1 })
        }
        w.clock.now = date("2026-12-29T12:00:00Z")
        w.model.refreshCertificateExpiry()
        #expect(await eventually { w.model.notifications.permission == .allowed })
        for _ in 0..<50 { await Task.yield() }
        #expect(w.model.controlDeletions[w.profile.id] != nil && w.model.profiles.count == 1, "the cleanup is still held")
        #expect(delivery.presented == 0)
        helper.held.release()
        await deletion?.value
        for _ in 0..<50 { await Task.yield() }
        #expect(w.model.profiles.isEmpty && delivery.presented == 0)
    }

    @Test("saving another certificate withdraws the notice before the old copy is cleaned up")
    func notificationReplaced() async throws {
        let delivery = FakeDelivery()
        let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"), delivery: delivery)
        defer { w.cleanUp() }
        #expect(await eventually { delivery.shown.count == 1 })
        var draft = ProfileDraft(w.profile)
        draft.openConnect?.clientIdentityID = nil
        var atStore: Int?
        let outcome = await w.model.save(draft, mode: .edit(w.profile.id)) { _ in
            // What the timer or a click on the app can do meanwhile.
            w.model.refreshCertificateExpiry()
            atStore = delivery.shown.count
        }
        #expect(outcome == .saved(w.profile.id) && atStore == 0)
        for _ in 0..<50 { await Task.yield() }
        #expect(delivery.shown.isEmpty && delivery.presented == 1 && w.model.identitySaves.isEmpty)
    }

    @Test("one timer waits for midnight or the expiry, and reads the date again when it ends")
    func timer() async throws {
        let w = try await Self.world(stored: details("2026-12-30T10:00:00Z"))
        defer { w.cleanUp() }
        #expect(await eventually { w.delays.requested.last == .seconds(12 * 3600) })
        #expect(w.warning == "Client certificate expires in 1 day, on 30 December 2026")
        w.clock.now = date("2026-12-30T00:00:00Z")
        w.delays.release()
        #expect(await eventually { w.warning == "Client certificate expires today" })
        #expect(await eventually { w.delays.requested.last == .seconds(10 * 3600) })
        // The Mac slept, and the time jumped far past the timer.
        w.clock.now = date("2027-01-05T08:00:00Z")
        w.delays.release()
        #expect(await eventually { w.warning == "Client certificate expired on 30 December 2026" })
        let count = w.delays.requested.count
        w.model.refreshCertificateExpiry()
        #expect(w.model.certificateTimer == nil && w.delays.requested.count == count)
    }

    @Test("the deadline is fixed before the timer's task runs")
    func timerDeadline() async throws {
        let w = try await Self.world(stored: details("2026-12-29T13:00:00Z"))
        defer { w.cleanUp() }
        #expect(await eventually { w.delays.requested.count == 1 })
        let armed = ContinuousClock.now
        w.model.certificateInstant = { armed }
        w.model.certificateSleep = { [delays = w.delays] in await delays.sleep(armed.duration(to: $0)) }
        w.model.refreshCertificateExpiry()
        // The Mac sleeps past the expiry before the task gets its first turn.
        w.model.certificateInstant = { armed + .seconds(7200) }
        w.clock.now = date("2026-12-29T14:00:00Z")
        #expect(await eventually { w.delays.requested.count == 2 })
        #expect(w.delays.requested.last == .seconds(3600), "due an hour after it was set, so already over")
    }

    @Test("a day that starts after midnight still ends at midnight")
    func lateDayStart() async throws {
        let w = try await Self.world(stored: details("2027-04-10T12:00:00Z"), now: "2027-03-28T10:00:00Z")
        defer { w.cleanUp() }
        // 28 March 2027 starts at 01:00 in this zone.
        w.clock.calendar.timeZone = try #require(TimeZone(identifier: "Asia/Beirut"))
        w.model.refreshCertificateExpiry()
        #expect(await eventually { w.delays.requested.last == .seconds(11 * 3600) })
    }

    @Test("each notice reads the date and the time zone again", arguments: [
        Notification.Name.NSCalendarDayChanged, .NSSystemClockDidChange, .NSSystemTimeZoneDidChange,
        NSApplication.didBecomeActiveNotification,
    ])
    func notices(name: Notification.Name) async throws {
        let w = try await Self.world(stored: details("2027-02-08T02:00:00Z"), now: "2027-02-07T23:00:00Z")
        defer { w.cleanUp() }
        #expect(w.warning == "Client certificate expires in 1 day, on 8 February 2027")
        w.clock.now = date("2027-02-07T23:00:01Z")
        w.clock.calendar.timeZone = try #require(TimeZone(identifier: "America/New_York"))
        w.notices.post(name: name, object: nil)
        #expect(await eventually { w.model.certificateNow == w.clock.now })
        #expect(w.warning == "Client certificate expires today")
        #expect(await eventually { w.delays.requested.last == .seconds(3 * 3600 - 1) })
    }

    @Test("a certificate only the open editor has is timed too, until the editor closes")
    func draftTimer() async throws {
        let w = try await Self.world(stored: details("2026-12-29T20:00:00Z"))
        defer { w.cleanUp() }
        #expect(await eventually { w.delays.requested.last == .seconds(8 * 3600) })
        let editor = w.editor()
        w.model.setDraftCertificateExpiry(date("2026-12-29T13:00:00Z"))
        #expect(await eventually { w.delays.requested.last == .seconds(3600) })
        await editor.discard()
        #expect(await eventually { w.delays.requested.last == .seconds(8 * 3600) })
    }

    @Test("an import shows its details on the card at once; the other places follow the save")
    func importAndSave() async throws {
        guard #available(macOS 15, *) else { return }
        for saves in [true, false] {
            let w = try await Self.world(stored: details("2027-02-08T12:00:00Z"))
            defer { w.cleanUp() }
            let editor = w.editor()
            #expect(editor.certificateCard.title == "alex@example.com")
            _ = try await ClientIdentityUITests.importFixture(editor, base: w.paths.baseDirectory)
            let card = editor.certificateCard
            #expect(card.title != "alex@example.com" && card.expiry?.hasPrefix("Expire") == true && !card.offersDetails)
            #expect(w.warning != nil)
            if saves {
                #expect(await editor.save())
                let saved = try #require(w.model.profiles.first)
                let identity = try #require(AppModel.clientIdentity(saved.backendExtension))
                #expect(identity != w.identity)
                #expect(w.model.certificateDetails.keys.elementsEqual([identity]))
            } else {
                await editor.discard()
                #expect(w.model.certificateDetails.keys.elementsEqual([w.identity]))
                #expect(w.warning != nil)
            }
        }
    }

    private static func show(_ editor: ProfileEditor) async {
        await editor.showCertificateDetails { SecretBytes(copying: Array("any".utf8)) }?.value
    }

    @Test("Show details fills in an earlier certificate without a save")
    func showDetails() async throws {
        guard #available(macOS 15, *) else { return }
        let found = details("2027-02-08T12:00:00Z")
        let w = try await Self.world(stored: nil, validator: Validator(result: .success(found)))
        defer { w.cleanUp() }
        let editor = w.editor()
        #expect(editor.certificateCard.expiry == "Details not available" && w.warning == nil)
        #expect(editor.showCertificateDetails { Issue.record("not asked for"); return nil } == nil)
        // An attempt that uses the certificate is not disturbed.
        let attempt = ProfileRuntimeState.connected(AttemptID())
        w.model.runtimeStates[w.profile.id] = attempt
        editor.requestCertificateDetails()
        #expect(editor.asksForDetails)
        #expect(editor.returnAction(on: .signInAndTrust) == .showCertificateDetails)
        #expect(editor.returnAction(on: .general) != .showCertificateDetails)
        await Self.show(editor)
        #expect(editor.certificateCard.title == "alex@example.com" && !editor.asksForDetails && !editor.importing)
        #expect(w.warning == "Client certificate expires in 41 days, on 8 February 2027")
        #expect(w.model.runtimeStates[w.profile.id] == attempt)
        #expect(try Data(contentsOf: w.paths.identityFile(w.identity)) == Data([1, 2, 3]))
    }

    @Test("the passphrase entry of Show details takes the cursor")
    func showDetailsCursor() async throws {
        guard #available(macOS 15, *) else { return }
        let w = try await Self.world(stored: nil, validator: Validator(result: .failure(.wrongPassphrase)))
        defer { w.cleanUp() }
        let editor = w.editor()
        let view = CursorWindow(CertificateDetailsPrompt(editor: editor))
        defer { view.window.close() }
        #expect(view.startsElsewhere())
        editor.requestCertificateDetails()
        #expect(await view.movesToFirst(of: 1))
    }

    @Test("a wrong passphrase keeps the entry open; an unreadable file is not asked for again")
    func showDetailsRefused() async throws {
        guard #available(macOS 15, *) else { return }
        let wrong = try await Self.world(stored: nil, validator: Validator(result: .failure(.wrongPassphrase)))
        defer { wrong.cleanUp() }
        var editor = wrong.editor()
        editor.requestCertificateDetails()
        await Self.show(editor)
        #expect(editor.formMessage == .clientIdentity(.wrongPassphrase) && editor.asksForDetails)
        editor.cancelCertificateDetails()
        #expect(!editor.asksForDetails && editor.certificateCard.offersDetails)

        let unreadable = try await Self.world(stored: nil, validator: Validator(result: .success(nil)))
        defer { unreadable.cleanUp() }
        editor = unreadable.editor()
        editor.requestCertificateDetails()
        await Self.show(editor)
        #expect(editor.certificateCard.expiry == CertificateCardDisplay.unreadable && !editor.certificateCard.offersDetails)
    }

    @Test("details that could not be saved are shown only in this editor")
    func showDetailsNotSaved() async throws {
        guard #available(macOS 15, *) else { return }
        let w = try await Self.world(stored: nil, validator: Validator(result: .success(details("2027-02-08T12:00:00Z"))),
                                     storage: ClientIdentityDetailsStorage(write: { _, _ in false }))
        defer { w.cleanUp() }
        let editor = w.editor()
        editor.requestCertificateDetails()
        await Self.show(editor)
        #expect(editor.certificateCard.warns && editor.certificateCard.note == CertificateCardDisplay.notSavedNote)
        #expect(w.warning == nil)
        #expect(w.editor().certificateCard.expiry == "Details not available")
    }
}
