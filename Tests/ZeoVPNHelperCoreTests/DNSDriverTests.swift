import Darwin
import Foundation
import PrivilegedIPC
import TestFolders
import Testing
import VPNCore
@testable import ZeoVPNHelperCore
import FixtureDNSRecord

// M3 D2c-2: the DNS driver, its stop control and the authorization binding.

private let profileText = "6f9619ff-8b86-4011-b42d-00c04fc964ff"
private let pinText = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let runA = "0000feed-0000-4000-8000-0000000000d2"
private let runB = "0000feed-0000-4000-8000-0000000000d3"
private let wallNow: Int64 = 1_800_000_000
/// The monotonic instant the binding tests bind at.
private let base = ContinuousClock.now
private let serverTexts = ["198.51.100.53", "198.51.100.55"]

private func activationRead(run: String = runA, pid: Int = 4242, expiresAt: Int64 = wallNow + 600,
                            servers: [String] = serverTexts, domains: [String] = ["a.test"]) -> FixtureActivationRead {
    func list(_ items: [String]) -> String { "[" + items.map { "\"\($0)\"" }.joined(separator: ",") + "]" }
    let entry = "{\"profileID\":\"\(profileText)\",\"endpoint\":{\"host\":\"gateway-a.test\",\"port\":8443},\"serverPin\":\"\(pinText)\","
        + "\"servers\":\(list(servers)),\"domains\":\(list(domains)),\"unusedPartners\":[\"198.51.100.52\",\"198.51.100.54\"]}"
    let owner = "{\"runID\":\"\(run)\",\"pid\":\(pid),\"startSeconds\":1700000000,\"startMicroseconds\":7}"
    let text = "{\"version\":2,\"expiresAt\":\(expiresAt),\"owner\":\(owner),\"entries\":[\(entry)]}"
    guard let activation = try? FixtureDNSActivation.parse(Data(text.utf8), now: wallNow) else { return .absent }
    return .active(activation)
}

private let subject = DNSAuthorization.Subject(
    profileID: ProfileID(rawValue: profileText)!, endpoint: try! VPNEndpoint(host: "gateway-a.test", port: 8443),
    serverCheck: .pin(ServerPin(rawValue: pinText)!), servers: serverTexts.map { IPAddressLiteral(rawValue: $0)! },
    domains: [DNSDomain(rawValue: "a.test")!])

/// The user's record in the app as the driver reads it: a yes to `servers`,
/// or that it was taken back.
private func approvalRead(servers: [String] = serverTexts) -> UserApprovalRead {
    guard let pilot = DNSPilotSubject(profileID: subject.profileID, endpoint: subject.endpoint, serverCheck: subject.serverCheck,
                                      servers: servers.map { IPAddressLiteral(rawValue: $0)! }, domains: subject.domains, profileDomains: []),
          let gateways = ProfileGateways(endpoints: [subject.endpoint], checks: [subject.serverCheck]),
          let yes = DNSApproval.Yes(pilot, gateways: gateways, approvedAt: wallNow) else { return .unreadable }
    return decided(.approved([yes]))
}
private func decided(_ decision: DNSApproval.Decision) -> UserApprovalRead {
    DNSApproval(uid: 501, profileID: subject.profileID, decidedAt: wallNow, decision: decision).map(UserApprovalRead.decided) ?? .unreadable
}
private let takenBack = decided(.takenBack)

/// An administrator's grant for the same names, which ends.
private func subjectGrant(expiresIn: Int64 = 600) throws -> DNSPilotGrant {
    let entry = try #require(subject.pilotSubject)
    return try #require(DNSPilotGrant(id: UUID(), uid: 501, issuedAt: wallNow - 1, expiresAt: wallNow + expiresIn, entries: [entry]))
}

@Suite("DNS authorization binding")
struct DNSAuthorizationTests {
    @Test("binds only an active, matching activation")
    func binding() throws {
        #expect(DNSAuthorization.bind(.absent, subject: subject, now: wallNow, at: base) == nil)
        #expect(DNSAuthorization.bind(.ownerGone, subject: subject, now: wallNow, at: base) == nil)
        #expect(DNSAuthorization.bind(activationRead(domains: ["b.test"]), subject: subject, now: wallNow, at: base) == nil)
        let bound = try #require(DNSAuthorization.bind(activationRead(), subject: subject, now: wallNow, at: base))
        #expect(bound.expiresAt == wallNow + 600 && bound.subject.servers.count == 2 && bound.unusedPartners.count == 2 && !bound.isPilot)
        // A fixture has one list, so it cannot say whose name one is: the same names with one from the profile never bind.
        for (domains, own) in [([], ["a.test"]), (["a.test"], ["b.test"])] {
            var mixed = DNSAuthorization.Subject(profileID: subject.profileID, endpoint: subject.endpoint, serverCheck: subject.serverCheck, servers: subject.servers,
                                                 domains: domains.map { DNSDomain(rawValue: $0)! })
            mixed.profileDomains = own.map { DNSDomain(rawValue: $0)! }
            #expect(DNSAuthorization.bind(activationRead(domains: domains + own), subject: mixed, now: wallNow, at: base) == nil)
        }
    }

    @Test("holds only for the same owner, run, expiry and entry, before the initial expiry")
    func holding() throws {
        let bound = try #require(DNSAuthorization.bind(activationRead(), subject: subject, now: wallNow, at: base))
        #expect(bound.holds(activationRead(), now: wallNow + 1, at: base))
        // A replacement never inherits: another run, another process, a renewed expiry.
        #expect(!bound.holds(activationRead(run: runB), now: wallNow + 1, at: base))
        #expect(!bound.holds(activationRead(pid: 4343), now: wallNow + 1, at: base))
        #expect(!bound.holds(activationRead(expiresAt: wallNow + 900), now: wallNow + 1, at: base))
        #expect(!bound.holds(activationRead(servers: ["198.51.100.53"]), now: wallNow + 1, at: base))
        #expect(!bound.holds(activationRead(), now: wallNow + 600, at: base))
        #expect(!bound.holds(.ownerGone, now: wallNow + 1, at: base))
        #expect(!bound.holds(FixtureActivationRead.refused(.degraded), now: wallNow + 1, at: base))
        // The monotonic bound holds even when the wall clock moved backward.
        #expect(!bound.holds(activationRead(), now: wallNow - 3_600, at: base + .seconds(600)))
        #expect(bound.holds(activationRead(), now: wallNow - 3_600, at: base + .seconds(599)))
    }
}

@Suite("DNS driver control")
struct DNSDriverControlTests {
    @Test("a driver that exits first hands its cleanup to teardown: one claim at a time until one is verified")
    func exitFirst() {
        let control = DNSDriverControl()
        #expect(control.isRunning)
        control.requestStop()
        #expect(!control.isRunning && !control.wait(until: .now + .seconds(1), now: { .now }))
        #expect(!control.claim())
        #expect(control.finish() == .teardown)
        #expect(control.awaitExit(until: .now + .seconds(1), now: { .now }) == .teardown)
        #expect(control.claim())
        // A competing claimant (recovery) waits while the first runs.
        #expect(!control.claim())
        control.endClaim(verified: false)
        #expect(!control.cleanupVerified)
        #expect(control.claim())
        control.endClaim(verified: true)
        #expect(control.cleanupVerified && !control.claim())
    }

    @Test("a timeout first fences the driver: nothing else claims until its own attempt ends")
    func timeoutFirst() {
        let control = DNSDriverControl()
        control.requestStop()
        #expect(control.awaitExit(until: .now, now: { .now }) == .driver)
        #expect(!control.claim())
        #expect(control.finish() == .driver)
        #expect(!control.claim())
        control.markDriverDone(verified: false)
        // Unverified: a later retry may claim, still one at a time.
        #expect(!control.cleanupVerified && control.claim() && !control.claim())
        control.endClaim(verified: true)
        #expect(control.cleanupVerified && !control.claim())

        let verified = DNSDriverControl()
        verified.requestStop()
        _ = verified.awaitExit(until: .now, now: { .now })
        _ = verified.finish()
        verified.markDriverDone(verified: true)
        #expect(verified.cleanupVerified && !verified.claim())
    }

    @Test("an exit racing the timeout has exactly one claimant", arguments: 0..<200)
    func race(iteration: Int) {
        let control = DNSDriverControl()
        control.requestStop()
        let deadline = ContinuousClock.now + .microseconds(iteration % 50)
        let driverClaim = Locked<DNSDriverControl.Claim?>(nil)
        let thread = Thread { driverClaim.set(control.finish()) }
        thread.start()
        let teardownClaim = control.awaitExit(until: deadline, now: { .now })
        while driverClaim.value == nil { usleep(100) }
        // Teardown claims exactly when the driver handed back.
        #expect((teardownClaim == .teardown) == (driverClaim.value == .teardown))
    }

    @Test("a stop wakes a waiting driver at once")
    func stopWakes() {
        let control = DNSDriverControl()
        let woke = Locked<Bool?>(nil)
        let thread = Thread { woke.set(control.wait(until: .now + .seconds(30), now: { .now })) }
        thread.start()
        usleep(20_000)
        let started = ContinuousClock.now
        control.requestStop()
        while woke.value == nil { usleep(1_000) }
        #expect(woke.value == false && started.duration(to: .now) < .seconds(5))
    }
}

/// A driver over doubles and a rendering script, run on a real thread.
@Suite("DNS driver")
struct DNSDriverTests {
    private static let tunnel: UInt32 = 21
    private static let attempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000031")!
    private static let guards = ["198.51.100.52/31", "198.51.100.54/31"].map { GuardRoute(prefix: IPPrefix(rawValue: $0)!, loopbackIndex: 1)! }

    private static let primary = """
        DNS configuration

        resolver #1
          nameserver[0] : 192.0.2.1
          flags    : Request A records
          reach    : 0x00020002 (Reachable,Directly Reachable Address)

        """
    private static let rendered = """
        resolver #2
          domain   : a.test
          nameserver[0] : 198.51.100.53
          nameserver[1] : 198.51.100.55
          flags    : Supplemental, Request A records
          reach    : 0x00000002 (Reachable)
          order    : 100000

        """
    private static let scoped = """
        DNS configuration (for scoped queries)

        resolver #1
          nameserver[0] : 192.0.2.1
          if_index : 4 (en0)
          flags    : Scoped, Request A records
          reach    : 0x00020002 (Reachable,Directly Reachable Address)

        """

    final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var offset: Duration = .zero
        /// The time while the clock stands still; nil while it runs.
        private var stopped: ContinuousClock.Instant?
        var now: ContinuousClock.Instant { lock.withLock { stopped ?? ContinuousClock.now + offset } }
        func advance(_ by: Duration) {
            lock.withLock { if let at = stopped { stopped = at + by } else { offset += by } }
        }
        /// From now on only `advance` moves the time.
        func stop() { lock.withLock { stopped = stopped ?? ContinuousClock.now + offset } }
        /// The time runs on from where it stands.
        func start() {
            lock.withLock {
                guard let at = stopped else { return }
                offset = ContinuousClock.now.duration(to: at)
                stopped = nil
            }
        }
    }

    final class Journal: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: ResolverLifecycleRecord?
        var record: ResolverLifecycleRecord? { lock.withLock { stored } }
        func commit(_ next: ResolverLifecycleRecord?) throws { lock.withLock { stored = next } }
    }

    /// One published lifecycle, its doubles, and a driver over them.
    final class Rig: @unchecked Sendable {
        let store = ResolverStoreDouble()
        let table = GuardTableDouble()
        let routes = RouteTableDouble()
        let journal = Journal()
        let clock = Clock()
        /// The user's own decision in the app as the driver reads it; a yes,
        /// unless the rig was made with a grant.
        let decision: Locked<UserApprovalRead>
        /// The pilot grant beside it; the authorization is bound from it when
        /// the rig was made with one.
        let pilot: Locked<PilotGrantRead>
        /// Section entries to refuse (as a timed-out acquisition), first come first refused.
        let sectionRefusals = Locked(0)
        private let reads = Locked<(@Sendable () -> UserApprovalRead)?>(nil)
        /// When set, answers every read of that decision the driver makes.
        var readDecision: (@Sendable () -> UserApprovalRead)? {
            get { reads.value }
            set { reads.set(newValue) }
        }
        let directory: URL
        let driver: DNSDriver
        let cleaned = Locked<Bool?>(nil)
        /// Network sections entered, and lifecycle guard writes seen outside one.
        let sections = Locked(0)
        let outsideWrites = Locked(0)
        /// Runs on entering each network section, before its work (a slow acquisition).
        let onSection = Locked<(@Sendable () -> Void)?>(nil)
        /// The wall clock the authorization reads; can move backward.
        let wall = Locked<Int64>(wallNow)
        /// How often the driver itself read the clock; not the reader, and not a test.
        let driverReads = Locked(0)
        /// Sessions the driver opened after a store loss, in order.
        let restartSessions = Locked<[ResolverStoreDouble.Session]>([])
        /// Prepares each restart session before the driver uses it.
        let onRestartSession = Locked<(@Sendable (ResolverStoreDouble.Session) -> Void)?>(nil)

        /// The lifecycle as each network section left it, noted on the driver's
        /// own thread. A test's thread reads this, never the lifecycle itself.
        let seen: Locked<(state: ResolverLifecycle.State, acceptedPolls: Int)>

        let session: ResolverStoreDouble.Session

        /// `warmUp` runs the stand-in tool once before anything is published:
        /// the first run of a new script can take longer than two passes may
        /// be apart, because macOS checks it.
        init(render: Bool = true, scriptBody: ((String) -> String)? = nil, withholdKill: Bool = false, warmUp: Bool = false,
             requiredPaths: DNSDriver.RequiredPaths = .init(), grant: DNSPilotGrant? = nil) throws {
            pilot = Locked(grant.map(PilotGrantRead.active) ?? .notArmed)
            decision = Locked(grant == nil ? approvalRead() : .none)
            directory = TestFolders.run.appendingPathComponent("zeo-driver-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            let dumpPath = directory.appendingPathComponent("dump").path
            let dump = DNSDriverTests.primary + (render ? "\n" + DNSDriverTests.rendered : "") + "\n" + DNSDriverTests.scoped
            try dump.write(toFile: dumpPath, atomically: false, encoding: .utf8)
            let scriptPath = directory.appendingPathComponent("tool").path
            let body = scriptBody?(directory.path) ?? "exec /bin/cat '\(dumpPath)'"
            try ("#!/bin/sh\n" + body + "\n").write(toFile: scriptPath, atomically: false, encoding: .utf8)
            guard chmod(scriptPath, 0o755) == 0 else { throw POSIXError(.EPERM) }
            if warmUp {
                _ = ResolverRenderingReader(executable: scriptPath, now: { ContinuousClock.now }).read(until: ContinuousClock.now + .seconds(10))
            }
            for server in subject.servers {
                let prefix = IPPrefix(rawValue: "\(server.rawValue)/32")!
                routes.selections[.init(prefix: prefix, scope: nil)] = KernelRoute(
                    prefix: IPPrefix(rawValue: "198.51.100.0/24")!, gateway: .link(index: DNSDriverTests.tunnel),
                    interfaceIndex: DNSDriverTests.tunnel, flags: UInt32(RTF_UP))
            }
            let clock = self.clock, journal = self.journal, reads = self.reads
            let sections = self.sections, outsideWrites = self.outsideWrites, inside = Locked(false), onSection = self.onSection
            let wall = self.wall, restartSessions = self.restartSessions
            let onRestartSession = self.onRestartSession, store = self.store, refusals = self.sectionRefusals
            let table = self.table, pilot = self.pilot, decision = self.decision, driverReads = self.driverReads
            table.onWrite = { if !inside.value { outsideWrites.set(outsideWrites.value + 1) } }
            session = store.session()
            let lifecycle = ResolverLifecycle(attempt: DNSDriverTests.attempt, tunnelIndex: DNSDriverTests.tunnel, session: session,
                                              guardTable: table, commit: journal.commit, now: { clock.now })
            let plan = RouteSliceDNSPlan.Plan(servers: subject.servers, serverRoutes: [], matchDomains: subject.domains,
                                              skippedServers: [], skippedDomains: [])
            guard lifecycle.prepare(plan: plan, guards: DNSDriverTests.guards) == .advanced(.guardsReady),
                  case .advanced(.published) = lifecycle.publish(),
                  let authorization = DNSAuthorization.bind(.init(user: decision.value, grant: pilot.value), uid: 501, subject: subject,
                                                            now: wallNow, at: clock.now)
            else { throw POSIXError(.EINVAL) }
            let seen = Locked((state: lifecycle.state, acceptedPolls: lifecycle.acceptedPolls))
            self.seen = seen
            // Only read inside a section: on the driver's thread, or by a
            // cleanup that runs after it has ended.
            nonisolated(unsafe) let noted = lifecycle
            driver = DNSDriver(
                lifecycle: lifecycle, authorization: authorization, tunnelIndex: DNSDriverTests.tunnel, plannedGuards: DNSDriverTests.guards,
                requiredPaths: requiredPaths,
                reader: withholdKill
                    ? ResolverRenderingReader(executable: scriptPath, now: { clock.now }, signal: { _, _ in 0 }, reapGrace: .milliseconds(50))
                    : ResolverRenderingReader(executable: scriptPath, now: { clock.now }),
                dependencies: .init(now: { driverReads.update { $0 += 1 }; return clock.now }, wallNow: { wall.value }, readActivation: { .absent },
                                    readApprovals: { .init(user: reads.value?() ?? decision.value, grant: pilot.value) },
                                    routes: routes, guardTable: table, inSection: { work in
                                        // One step: a test's reset must not be overwritten.
                                        if refusals.update({ count in
                                            guard count > 0 else { return false }
                                            count -= 1
                                            return true
                                        }) { return false }
                                        sections.set(sections.value + 1)
                                        onSection.value?()
                                        inside.set(true); work(); inside.set(false)
                                        seen.set((state: noted.state, acceptedPolls: noted.acceptedPolls))
                                        return true
                                    }, makeSession: {
                                        let session = store.session()
                                        onRestartSession.value?(session)
                                        restartSessions.set(restartSessions.value + [session])
                                        return session
                                    }, attemptCurrent: { true }))
            // The setup's own prepare and publish ran before any driver.
            outsideWrites.set(0)
        }

        func start() {
            let driver = self.driver, cleaned = self.cleaned
            Thread { driver.run { cleaned.set($0) } }.start()
        }

        func await(within seconds: Int = 8, _ condition: () -> Bool) -> Bool {
            let limit = ContinuousClock.now + .seconds(seconds)
            while !condition() {
                guard ContinuousClock.now < limit else { return false }
                usleep(10_000)
            }
            return true
        }

        /// Waits until the driver only waits, and returns its steps so far. A
        /// waiting driver reads the clock once for each slice of its wait; one
        /// that spins takes a step again after a few reads. So the reads count
        /// from the last step. Nil if that never comes to an end.
        func stepsOnceIdle() -> Int? {
            var steps = driver.steps, first = driverReads.value
            let isIdle = self.await(within: 20) {
                // Read before the steps, so that none of them is missed.
                let reads = driverReads.value, now = driver.steps
                guard now == steps else {
                    (steps, first) = (now, driverReads.value)
                    return false
                }
                return reads - first >= 30
            }
            return isIdle ? steps : nil
        }

        deinit { try? FileManager.default.removeItem(at: directory) }
    }

    private static let requiredRoutes = subject.servers.map {
        RouteRequest(prefix: IPPrefix(rawValue: "\($0.rawValue)/32")!, gateway: .link(index: tunnel), interfaceIndex: tunnel, scoped: false)
    }

    private func pathRig() throws -> Rig {
        let rig = try Rig(requiredPaths: .init(routes: Self.requiredRoutes, addresses: subject.servers))
        for route in Self.requiredRoutes { try rig.routes.add(route) }
        return rig
    }

    @Test("a required route lost while the second qualifying poll is collected never reports configured")
    func routeLostDuringReadiness() throws {
        let rig = try pathRig()
        let polls = Locked(0), labels = Locked<[ResolverLifecycle.Label]>([])
        let routes = rig.routes
        rig.driver.onLabel = { labels.set(labels.value + [$0]) }
        rig.driver.onEvidence = {
            polls.set(polls.value + 1)
            if polls.value == 2 { try? routes.delete(Self.requiredRoutes[1]) }
        }
        rig.start()
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.routeLost) })
        // The driver publishes its diagnosis after the section.
        #expect(rig.await { rig.driver.snapshot.diagnosis?.failure == .routeLost })
        #expect(!labels.value.contains(.dnsConfigured) && rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        #expect(rig.outsideWrites.value == 0)
    }

    @Test("while the network section stays busy, an observed route loss shows cleanup pending, never configured, and the guards stay")
    func routeLossVisibleWhileBlocked() throws {
        let rig = try pathRig()
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        let guards = rig.table.rows
        rig.sectionRefusals.set(.max)
        try rig.routes.delete(Self.requiredRoutes[0])
        rig.driver.control.reconnected(dnsChanged: false)
        #expect(rig.await { rig.driver.label == .dnsFailedCleanupPending })
        #expect(rig.driver.snapshot.diagnosis?.failure == .routeLost)
        #expect(rig.table.rows == guards && !guards.isEmpty && rig.store.keys.count == 1)
        try rig.routes.add(Self.requiredRoutes[0])
        rig.sectionRefusals.set(0)
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.routeLost) && rig.driver.label == .dnsFailed })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("a pilot approval revoked or expired while the network section stays busy: cleanup pending at once, then withdrawn",
          arguments: [false, true])
    func pilotRevocationVisibleWhileBlocked(expired: Bool) throws {
        let rig = try Rig(grant: try subjectGrant())
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        let guards = rig.table.rows
        rig.sectionRefusals.set(.max)
        if expired { rig.clock.advance(.seconds(601)) } else { rig.pilot.set(.absent) }
        rig.driver.control.reconnected(dnsChanged: false)
        #expect(rig.await { rig.driver.label == .dnsFailedCleanupPending })
        #expect(rig.driver.snapshot.diagnosis?.failure == .activationRevoked)
        #expect(rig.table.rows == guards && !guards.isEmpty && rig.store.keys.count == 1)
        rig.sectionRefusals.set(0)
        #expect(rig.await { rig.driver.label == .dnsFailed && rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("a yes in the app takes over from the grant at once and outlives it; taking it back withdraws without waiting for the next check")
    func approvalTakesOver() throws {
        let rig = try Rig(grant: try subjectGrant())
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        rig.decision.set(approvalRead())
        rig.driver.control.approvalChanged()
        #expect(rig.await { rig.driver.authorization.expiresAt == nil })
        // Past the grant's end nothing goes, and the driver does not spin.
        rig.pilot.set(.invalid(.expired))
        rig.wall.set(wallNow + 700)
        rig.clock.advance(.seconds(700))
        #expect(rig.await { rig.driver.steps > 0 && rig.driver.label == .dnsConfigured })
        let steps = try #require(rig.stepsOnceIdle())
        #expect(rig.driver.steps == steps && rig.driver.label == .dnsConfigured && rig.store.keys.count == 1)
        // No clock moves here: only the wake can bring this about.
        rig.decision.set(takenBack)
        rig.driver.control.approvalChanged()
        #expect(rig.await { rig.driver.label == .dnsFailed && rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("a taking back ends the driver's names for good, although the same names are approved again before it looks")
    func takenBackForGood() throws {
        let rig = try Rig()
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        // What it can read never changes: the new yes was faster.
        rig.driver.control.takeBack()
        rig.driver.control.approvalChanged()
        #expect(rig.await { rig.driver.label == .dnsFailed && rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("a route loss seen while the network section is busy still withdraws, although the route came back")
    func routeLossIsLatched() throws {
        let rig = try pathRig()
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        let routes = rig.routes, refusals = rig.sectionRefusals
        // The loss is observed, the section refused, and only then does the
        // route return.
        let before = rig.driver.steps
        refusals.set(1)
        try routes.delete(Self.requiredRoutes[0])
        rig.clock.advance(DNSDriver.revalidationInterval + .seconds(1))
        rig.driver.control.reconnected(dnsChanged: false)
        #expect(rig.await { refusals.value == 0 })
        try routes.add(Self.requiredRoutes[0])
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.routeLost) })
        #expect(rig.driver.steps > before && rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("a matching publication becomes configured; teardown then claims it and removes everything")
    func configuredThenTeardown() throws {
        let rig = try Rig()
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        // M3 D3c: the snapshot pairs the label with its diagnosis.
        let snapshot = rig.driver.snapshot
        #expect(snapshot.label == .dnsConfigured && snapshot.diagnosis?.failure == nil && snapshot.diagnosis?.added == true)
        #expect(snapshot.diagnosis?.lastPoll == .passed && (snapshot.diagnosis?.gradedPolls ?? 0) >= 2)
        rig.driver.control.requestStop()
        try #require(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
        #expect(rig.driver.cleanUp())
        #expect(try rig.store.session().helperKeys().isEmpty)
        #expect(rig.table.rows.isEmpty && rig.journal.record == nil && rig.cleaned.value == nil)
    }

    @Test("an approval taken back, or replaced by one for other servers, revokes the publication before readiness", arguments: [false, true])
    func revoked(replaced: Bool) throws {
        let rig = try Rig(render: false)
        rig.decision.set(replaced ? approvalRead(servers: ["198.51.100.53"]) : takenBack)
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsFailed })
        #expect(rig.seen.value.state == .dnsFailed(.activationRevoked) || rig.driver.label == .dnsFailed)
        #expect(try rig.store.session().helperKeys().isEmpty)
        #expect(rig.table.rows.isEmpty && rig.journal.record == nil)
        rig.driver.control.requestStop()
        #expect(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
    }

    @Test("an approval taken back while a poll collects: that poll's evidence is never accepted")
    func revokedDuringCollection() throws {
        let rig = try Rig()
        // One read finds it taken back: the first read after the evidence.
        let goneOnce = Locked(false)
        rig.driver.onEvidence = { goneOnce.set(true) }
        rig.readDecision = {
            if goneOnce.value { goneOnce.set(false); return takenBack }
            return approvalRead()
        }
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsFailed })
        rig.driver.control.requestStop()
        #expect(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
        #expect(rig.seen.value.acceptedPolls == 0)
        #expect(rig.seen.value.state == .dnsFailed(.activationRevoked))
        // M3 D3c: the dropped evidence is an ungraded poll.
        #expect(rig.driver.snapshot.diagnosis?.ungradedPolls == 1 && rig.driver.snapshot.diagnosis?.failure == .activationRevoked)
    }

    @Test("evidence whose last authorization read ends at the deadline is never graded")
    func lateEvidence() throws {
        let rig = try Rig()
        // The read after the evidence takes past the readiness deadline.
        let late = Locked(false)
        rig.driver.onEvidence = { late.set(true) }
        let clock = rig.clock
        rig.readDecision = {
            if late.value { late.set(false); clock.advance(.seconds(11)) }
            return approvalRead()
        }
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsFailed })
        #expect(rig.seen.value.acceptedPolls == 0)
        // M3 D3c: collected but never graded, then withdrawn at the deadline.
        let diagnosis = rig.driver.snapshot.diagnosis
        #expect(diagnosis?.failure == .notReady && diagnosis?.gradedPolls == 0 && diagnosis?.lastPoll == EngineNetworkReport.DNSDiagnosis.LastPoll.none)
        #expect(diagnosis?.ungradedPolls == 1 && diagnosis?.evidenceMisses == 0 && diagnosis?.added == true)
        rig.driver.control.requestStop()
        _ = rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now })
    }

    @Test("a section acquired only at or past the deadline grades nothing")
    func lateSection() throws {
        let rig = try Rig()
        let late = Locked(false), clock = rig.clock
        rig.driver.onEvidence = { late.set(true) }
        rig.onSection.set { if late.value { late.set(false); clock.advance(.seconds(11)) } }
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsFailed })
        #expect(rig.seen.value.acceptedPolls == 0)
        rig.driver.control.requestStop()
        _ = rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now })
    }

    @Test("a stop that arrives during collection: the driver mutates nothing after its read")
    func stopDuringCollection() throws {
        let rig = try Rig()
        let driver = rig.driver
        let stopped = Locked(false)
        driver.onEvidence = { driver.control.requestStop(); stopped.set(true) }
        rig.readDecision = { stopped.value ? takenBack : approvalRead() }
        rig.start()
        // Also when the evidence that asks for the stop never comes.
        defer { stop(rig) }
        try #require(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
        // No revoke ran: the published entry and both guards wait for the claimant.
        #expect(stopped.value && rig.seen.value.acceptedPolls == 0)
        #expect(try rig.store.session().helperKeys().count == 1 && rig.table.rows.count == 2)
        try #require(rig.driver.control.claim())
        let clear = rig.driver.cleanUp()
        rig.driver.control.endClaim(verified: clear)
        #expect(clear && rig.table.rows.isEmpty && rig.outsideWrites.value == 0)
    }

    @Test("an approval already taken back stops the poll before any evidence is collected")
    func revokedBeforeCollection() throws {
        let rig = try Rig(scriptBody: { dir in "echo run >> '\(dir)/runs'\nexec /bin/cat '\(dir)/dump'" })
        rig.decision.set(takenBack)
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsFailed })
        #expect(!FileManager.default.fileExists(atPath: rig.directory.appendingPathComponent("runs").path))
        // The revoke's guard deletions ran inside the network section.
        #expect(rig.table.rows.isEmpty && rig.sections.value >= 1 && rig.outsideWrites.value == 0)
        rig.driver.control.requestStop()
        _ = rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now })
    }

    @Test("a teardown that cannot confirm removal still closes the session, so the temporary value goes")
    func cleanupClosesSession() throws {
        let rig = try Rig()
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        rig.driver.control.requestStop()
        try #require(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
        rig.session.failNext = .unavailable
        #expect(!rig.driver.cleanUp())
        #expect(rig.store.keys.isEmpty)
        #expect(rig.journal.record != nil)
    }

    @Test("cleanup confirms only once a killed rendering child is reaped")
    func cleanupDrainsReader() throws {
        let rig = try Rig(scriptBody: { dir in "echo $$ > '\(dir)/pid'\nexec /bin/sleep 30" }, withholdKill: true)
        // A pending child, as a timed-out poll leaves one: the kill is withheld.
        #expect(rig.driver.reader.read(until: .now + .milliseconds(300)) == .failure(.timedOut))
        #expect(rig.driver.reader.hasPendingChild)
        // Under load the child may write its pid only after the timeout.
        let pidPath = rig.directory.appendingPathComponent("pid").path
        var text = ""
        #expect(rig.await {
            text = (try? String(contentsOfFile: pidPath, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return pid_t(text) != nil
        })
        let pid = try #require(pid_t(text))
        rig.driver.control.requestStop()
        _ = rig.driver.control.finish()
        // Still running after the drain bound: not confirmed.
        #expect(!rig.driver.cleanUp())
        #expect(kill(pid, SIGKILL) == 0)
        #expect(rig.driver.cleanUp())
        #expect(!rig.driver.reader.hasPendingChild)
    }

    @Test("no readiness by the deadline withdraws the entry")
    func deadline() throws {
        let rig = try Rig(render: false)
        // Set by the driver itself after a step, so no test thread reads its lifecycle.
        let isGraded = Locked(false)
        rig.driver.onLabel = { [weak driver = rig.driver] _ in
            if let driver, driver.lifecycle.acceptedPolls >= 1 { isGraded.set(true) }
        }
        rig.start()
        // One look at least, however busy this Mac is, before its time is over.
        #expect(rig.await { isGraded.value })
        #expect(rig.driver.label == .none)
        rig.clock.advance(.seconds(11))
        #expect(rig.await { rig.driver.label == .dnsFailed })
        #expect(try rig.store.session().helperKeys().isEmpty)
        #expect(rig.table.rows.isEmpty && rig.journal.record == nil)
        // M3 D3c: the polls saw the entry never rendered.
        let diagnosis = rig.driver.snapshot.diagnosis
        #expect(diagnosis?.failure == .notReady && diagnosis?.added == true && (diagnosis?.gradedPolls ?? 0) >= 1)
        guard case .failed(let reasons)? = diagnosis?.lastPoll else { Issue.record("expected a failed last poll"); return }
        #expect(reasons.contains(.notRendered))
        rig.driver.control.requestStop()
        _ = rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now })
    }

    @Test("a driver blocked in a poll is fenced at the teardown bound and claims its own cleanup")
    func fencedDriver() throws {
        let rig = try Rig(scriptBody: { dir in "echo $$ > '\(dir)/pid'\nexec /bin/sleep 120" })
        // So that the poll's limit does not come first on a busy Mac.
        rig.clock.stop()
        rig.start()
        let pidFile = rig.directory.appendingPathComponent("pid").path
        #expect(rig.await { FileManager.default.fileExists(atPath: pidFile) })
        rig.driver.control.requestStop()
        #expect(rig.driver.control.awaitExit(until: .now + .milliseconds(200), now: { .now }) == .driver)
        // Fenced, still in its step: nothing is released yet, and no other path may clean.
        #expect(!rig.driver.control.cleanupVerified && !rig.driver.control.claim() && rig.cleaned.value == nil)
        #expect(try rig.store.session().helperKeys().count == 1 && rig.table.rows.count == 2)
        let text = try String(contentsOfFile: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let pid = try #require(pid_t(text))
        #expect(kill(pid, SIGKILL) == 0)
        #expect(rig.await { rig.cleaned.value != nil })
        #expect(rig.cleaned.value == true && rig.driver.control.cleanupVerified)
        #expect(try rig.store.session().helperKeys().isEmpty)
        #expect(rig.table.rows.isEmpty && rig.journal.record == nil && !rig.driver.reader.hasPendingChild)
    }

    // MARK: Piece 3b: revalidation, expiry, readback, store loss, reconnect

    /// A started rig that reached configured.
    private func configuredRig(grant: DNSPilotGrant? = nil) throws -> Rig {
        let rig = try Rig(grant: grant)
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        return rig
    }

    private func stop(_ rig: Rig) {
        rig.driver.control.requestStop()
        _ = rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now })
    }

    @Test("the 15 s revalidation withdraws a configured entry whose approval is taken back or replaced", arguments: [false, true])
    func revalidationWithdraws(replaced: Bool) throws {
        let rig = try configuredRig()
        rig.decision.set(replaced ? approvalRead(servers: ["198.51.100.53"]) : takenBack)
        usleep(300_000)
        #expect(rig.driver.label == .dnsConfigured)
        rig.clock.advance(.seconds(16))
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.journal.record == nil)
        stop(rig)
    }

    @Test("expiry is monotonic: a wall clock moved backward neither extends it nor delays the wakeup")
    func expiryIgnoresWallRollback() throws {
        let rig = try configuredRig(grant: try subjectGrant())
        // The grant would hold for an hour on the rolled-back wall clock.
        rig.wall.set(wallNow - 3_600)
        rig.clock.advance(.seconds(601))
        #expect(rig.await(within: 3) { rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        stop(rig)
    }

    @Test("a configured readback that finds the key absent withdraws without a delete; absence releases the guards")
    func readbackAbsent() throws {
        let rig = try configuredRig()
        let key = try #require(rig.store.keys.first)
        rig.store.foreignUpdate(key, to: .absent)
        rig.clock.advance(.seconds(16))
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.readbackLost) })
        #expect(rig.session.removes == 0 && rig.table.rows.isEmpty && rig.journal.record == nil)
        stop(rig)
    }

    @Test("drift then an identical replacement: zero deletes, the key and the guards stay, cleanup pending")
    func readbackDriftThenReplacement() throws {
        let rig = try configuredRig()
        let key = try #require(rig.store.keys.first)
        let mine = rig.store.value(key)
        rig.store.foreignUpdate(key, to: .absent)
        // The replacement lands as the withdrawal enters the section, after the drifted readback.
        let store = rig.store
        rig.onSection.set { if store.value(key) == .absent { store.foreignUpdate(key, to: mine) } }
        rig.clock.advance(.seconds(16))
        #expect(rig.await { rig.driver.label == .dnsFailedCleanupPending })
        rig.clock.advance(.seconds(6))
        usleep(300_000)
        #expect(rig.session.removes == 0 && rig.store.value(key) == mine && rig.table.rows.count == 2)
        #expect(rig.journal.record?.resolver != nil)
        stop(rig)
    }

    @Test("an unreadable configured readback ends deletion authority: the present entry is kept")
    func readbackUnreadable() throws {
        let rig = try configuredRig()
        let key = try #require(rig.store.keys.first)
        rig.session.failNext = .unavailable
        rig.clock.advance(.seconds(16))
        #expect(rig.await { rig.driver.label == .dnsFailedCleanupPending })
        #expect(rig.session.removes == 0 && rig.store.keys == [key] && rig.table.rows.count == 2)
        stop(rig)
    }

    @Test("configd restart before readiness: the poll that finds the session dead is an evidence miss, with no failure yet")
    func storeLostEvidenceMiss() throws {
        let rig = try Rig(render: false)
        // Noted after that very step, on the driver's thread: a second later
        // the restart is due, which names the failure.
        let atLoss = Locked<(label: ResolverLifecycle.Label, diagnosis: EngineNetworkReport.DNSDiagnosis?)?>(nil)
        rig.driver.onLabel = { [unowned driver = rig.driver] _ in
            guard atLoss.value == nil, case .storeLost(.publication) = driver.lifecycle.state else { return }
            atLoss.set((driver.snapshot.label, driver.snapshot.diagnosis))
        }
        rig.start()
        #expect(rig.await { rig.seen.value.acceptedPolls >= 1 })
        rig.store.restartConfigd()
        #expect(rig.await { atLoss.value != nil })
        #expect(atLoss.value?.label == .dnsFailed)
        let diagnosis = atLoss.value?.diagnosis
        #expect(diagnosis?.evidenceMisses == 1 && diagnosis?.failure == nil && diagnosis?.added == true)
        stop(rig)
    }

    @Test("configd restart while configured: store lost, then a fresh session proves the key gone and the guards go; never a re-add")
    func storeRestartNoReadd() throws {
        let rig = try configuredRig()
        rig.store.restartConfigd()
        rig.clock.advance(.seconds(16))
        #expect(rig.await { if case .storeLost(.publication) = rig.seen.value.state { true } else { false } })
        rig.clock.advance(.seconds(1))
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.storeLost) })
        #expect(rig.restartSessions.value.count == 1 && rig.restartSessions.value.allSatisfy { $0.adds == 0 })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.journal.record == nil && rig.driver.label == .dnsFailed)
        stop(rig)
    }

    @Test("an approval taken back during store loss: the restart releases the guards, and the reason is the taking back")
    func storeLossCleanupOnly() throws {
        let rig = try configuredRig()
        rig.store.restartConfigd()
        rig.clock.advance(.seconds(16))
        #expect(rig.await { if case .storeLost(.publication) = rig.seen.value.state { true } else { false } })
        rig.decision.set(takenBack)
        rig.clock.advance(.seconds(1))
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.table.rows.isEmpty && rig.journal.record == nil && rig.store.keys.isEmpty)
        stop(rig)
    }

    @Test("the restart reads the approval itself: a taking back right after the 1 s check is still the reason")
    func restartRechecksAuthorization() throws {
        let rig = try configuredRig()
        rig.store.restartConfigd()
        rig.clock.advance(.seconds(16))
        #expect(rig.await { if case .storeLost(.publication) = rig.seen.value.state { true } else { false } })
        // From now on: the 1 s check's read finds the yes, every later read does not.
        let reads = Locked(0)
        rig.readDecision = {
            reads.set(reads.value + 1)
            return reads.value == 1 ? approvalRead() : takenBack
        }
        rig.clock.advance(.seconds(1))
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.table.rows.isEmpty && rig.store.keys.isEmpty)
        stop(rig)
    }

    @Test("an unavailable store backs off 1, 2, 4, 8 then 15 s; a stop ends the wait at once")
    func restartBackoff() throws {
        let rig = try Rig()
        let isLost = Locked(false), stepsDone = Locked(0), driver = rig.driver
        // A label is published after each step, when the next times are set.
        driver.onLabel = { [unowned driver] _ in
            stepsDone.update { $0 += 1 }
            if case .storeLost = driver.lifecycle.state { isLost.set(true) }
        }
        rig.start()
        // Also when a check below ends the test: the driver's cleanup waits on
        // the same clock, so that has to run again first.
        defer {
            rig.clock.start()
            stop(rig)
        }
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        // The clock moves only when the test moves it, so a slow machine adds
        // nothing to the times below.
        let clock = rig.clock, attemptsAt = Locked<[ContinuousClock.Instant]>([])
        clock.stop()
        rig.store.restartConfigd()
        rig.onRestartSession.set { session in
            session.failNext = .unavailable
            attemptsAt.set(attemptsAt.value + [clock.now])
        }
        clock.advance(.seconds(16))
        try #require(rig.await { isLost.value })
        let lostAt = clock.now
        for second in 1...45 {
            clock.advance(.seconds(1))
            // A waiting driver reads the clock once for each slice of its wait.
            // The first read from here finds a step that is due; the second is
            // in that step or in the next wait. So then the step is counted,
            // and the wait below is for its end.
            let reads = rig.driverReads.value
            try #require(rig.await { rig.driverReads.value - reads >= 2 && driver.steps == stepsDone.value }, "no end of the step at \(second) s")
        }
        let seconds = attemptsAt.value.map { lostAt.duration(to: $0) }
        #expect(seconds == [1, 3, 7, 15, 30, 45].map { .seconds($0) })
        clock.start()
        let began = ContinuousClock.now
        stop(rig)
        #expect(began.duration(to: .now) < .seconds(2))
    }

    @Test("a reconnect whose DNS metadata changed withdraws; an unchanged one revalidates at once")
    func reconnect() throws {
        let changed = try configuredRig()
        changed.driver.control.reconnectStarted()
        changed.driver.control.reconnected(dnsChanged: true)
        #expect(changed.await { changed.seen.value.state == .dnsFailed(.activationRevoked) })
        stop(changed)

        let unchanged = try configuredRig()
        unchanged.decision.set(takenBack)
        unchanged.driver.control.reconnectStarted()
        unchanged.driver.control.reconnected(dnsChanged: false)
        // No clock advance: the reconnect itself forced the revalidation.
        #expect(unchanged.await { unchanged.seen.value.state == .dnsFailed(.activationRevoked) })
        stop(unchanged)
    }

    @Test("a reconnect revocation whose section acquisition timed out stays latched and runs on the retry")
    func reconnectRevocationRetries() throws {
        let rig = try configuredRig()
        rig.sectionRefusals.set(2)
        rig.driver.control.reconnectStarted()
        rig.driver.control.reconnected(dnsChanged: true)
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.sectionRefusals.value == 0 && rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        stop(rig)
    }

    @Test("expiry reached while a poll waits for the section: its evidence is never graded")
    func expiryWhileWaitingForSection() throws {
        let rig = try Rig(grant: try subjectGrant(expiresIn: 5))
        let late = Locked(false), clock = rig.clock
        rig.driver.onEvidence = { late.set(true) }
        // Past the 5 s expiry, before the 10 s readiness deadline.
        rig.onSection.set { if late.value { late.set(false); clock.advance(.seconds(6)) } }
        rig.start()
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.seen.value.acceptedPolls == 0)
        stop(rig)
    }

    @Test("an approval taken back while the restart waits for the section is the reason")
    func restartLosesAuthorizationInSection() throws {
        let rig = try configuredRig()
        rig.store.restartConfigd()
        rig.clock.advance(.seconds(16))
        #expect(rig.await { if case .storeLost(.publication) = rig.seen.value.state { true } else { false } })
        let decision = rig.decision
        rig.onSection.set { decision.set(takenBack) }
        rig.clock.advance(.seconds(1))
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.table.rows.isEmpty && rig.store.keys.isEmpty && rig.journal.record == nil)
        stop(rig)
    }

    @Test("an approval taken back while the restart closes the old session is the reason")
    func restartLosesAuthorizationWhileBlocking() throws {
        let rig = try configuredRig()
        // The restart is due a second after the loss, and not before the hooks are set.
        rig.clock.stop()
        rig.store.restartConfigd()
        rig.clock.advance(.seconds(16))
        #expect(rig.await { if case .storeLost(.publication) = rig.seen.value.state { true } else { false } })
        // The 1 s check reads before the restart: it still finds the yes.
        let decision = rig.decision, armed = Locked(false)
        rig.session.onClose = { if armed.value { decision.set(takenBack) } }
        rig.onSection.set { armed.set(true) }
        rig.clock.start()
        rig.clock.advance(.seconds(1))
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.activationRevoked) })
        #expect(rig.table.rows.isEmpty && rig.store.keys.isEmpty && rig.journal.record == nil)
        stop(rig)
    }

    @Test("a stop requested while the restart closes the old session: the key stays gone and nothing is added")
    func restartStoppedWhileClosing() throws {
        let rig = try configuredRig()
        // As above.
        rig.clock.stop()
        rig.store.restartConfigd()
        rig.clock.advance(.seconds(16))
        #expect(rig.await { if case .storeLost(.publication) = rig.seen.value.state { true } else { false } })
        let control = rig.driver.control, armed = Locked(false), isAskedToStop = Locked(false)
        rig.session.onClose = { if armed.value { control.requestStop(); isAskedToStop.set(true) } }
        rig.onSection.set { armed.set(true) }
        rig.clock.start()
        rig.clock.advance(.seconds(1))
        #expect(control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
        #expect(isAskedToStop.value)
        #expect(rig.store.keys.isEmpty && rig.restartSessions.value.allSatisfy { $0.adds == 0 })
    }

    @Test("a reconnect between two passes starts readiness over: the pass before it never pairs with one after")
    func reconnectResetsReadiness() throws {
        // Only passes that start at most 250 ms apart (maximumGap) can pair. A
        // busy machine can miss that, so there are a few tries.
        for _ in 1...5 {
            let rig = try Rig(warmUp: true)
            defer { stop(rig) }
            let driver = rig.driver, control = driver.control, decision = rig.decision
            let fired = Locked(false), readyAfter = Locked<Int?>(nil), firstPassed = Locked(false)
            let stepRead = Locked<ContinuousClock.Instant?>(nil), secondStarted = Locked<ContinuousClock.Instant?>(nil)
            // The driver reads the authorization right after a pass has started.
            rig.readDecision = {
                if stepRead.value == nil { stepRead.set(.now) }
                return decision.value
            }
            // Runs after each of the driver's steps, on its thread.
            driver.onLabel = { label in
                let polls = driver.lifecycle.acceptedPolls, passed = driver.lifecycle.lastPollReasons?.isEmpty == true
                if polls == 2, firstPassed.value, passed, secondStarted.value == nil { secondStarted.set(stepRead.value) }
                // Readiness takes two passes at least. Right after the first, a
                // whole reconnect happens.
                if !fired.value, polls == 1 {
                    fired.set(true)
                    firstPassed.set(passed)
                    control.reconnectStarted()
                    control.reconnected(dnsChanged: false)
                    // Far enough past the first pass that, without the reset, the
                    // next pass would complete the pair (separation 100 ms).
                    usleep(120_000)
                }
                if label == .dnsConfigured, readyAfter.value == nil { readyAfter.set(polls) }
                stepRead.set(nil)
            }
            let began = ContinuousClock.now
            rig.start()
            // The label is visible a moment before the count.
            #expect(rig.await { readyAfter.value != nil })
            // One pass before the reconnect, then a fresh run after it.
            #expect((readyAfter.value ?? 0) >= 3)
            // Both graded polls passed. The first started after `began` and the
            // second before its read, so the real gap was smaller.
            if let second = secondStarted.value, second - began <= ResolverLifecycle.maximumGap { return }
        }
        Issue.record("the passes were too far apart in every try: a missing reset would not have shown", severity: .warning)
    }

    @Test("a reconnect overtaking a poll discards its evidence; the deadline withdrawal still runs")
    func reconnectDiscardsEvidence() throws {
        let rig = try Rig()
        let control = rig.driver.control
        // The first poll's evidence is overtaken by a reconnect that has not finished.
        rig.driver.onEvidence = { if !control.epoch.reconnecting { control.reconnectStarted() } }
        // A label is published at the end of a step, so that poll is then over.
        let isPollOver = Locked(false)
        rig.driver.onLabel = { _ in if control.epoch.reconnecting { isPollOver.set(true) } }
        rig.start()
        defer { stop(rig) }
        try #require(rig.await { isPollOver.value })
        #expect(rig.seen.value.acceptedPolls == 0 && rig.driver.label == .none)
        rig.clock.advance(.seconds(11))
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.notReady) })
        #expect(rig.seen.value.acceptedPolls == 0)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("a finished driver sleeps: no steps without a stop or a reconnect")
    func idleDoesNotSpin() throws {
        let rig = try Rig()
        rig.decision.set(takenBack)
        rig.start()
        #expect(rig.await { rig.seen.value.state == .dnsFailed(.activationRevoked) })
        usleep(200_000)
        let steps = rig.driver.steps
        usleep(1_000_000)
        #expect(rig.driver.steps == steps)
        stop(rig)
    }
}
