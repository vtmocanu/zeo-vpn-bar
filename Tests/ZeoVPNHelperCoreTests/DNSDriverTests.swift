#if ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// M3 D2c-2: the DNS driver, its stop control and the authorization binding.

private let profileText = "6f9619ff-8b86-4011-b42d-00c04fc964ff"
private let pinText = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let runA = "0000feed-0000-4000-8000-0000000000d2"
private let runB = "0000feed-0000-4000-8000-0000000000d3"
private let wallNow: Int64 = 1_800_000_000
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
    pin: ServerPin(rawValue: pinText)!, servers: serverTexts.map { IPAddressLiteral(rawValue: $0)! },
    domains: [DNSDomain(rawValue: "a.test")!])

@Suite("DNS authorization binding")
struct DNSAuthorizationTests {
    @Test("binds only an active, matching activation")
    func binding() throws {
        #expect(DNSAuthorization.bind(.absent, subject: subject, now: wallNow) == nil)
        #expect(DNSAuthorization.bind(.ownerGone, subject: subject, now: wallNow) == nil)
        #expect(DNSAuthorization.bind(activationRead(domains: ["b.test"]), subject: subject, now: wallNow) == nil)
        let bound = try #require(DNSAuthorization.bind(activationRead(), subject: subject, now: wallNow))
        #expect(bound.expiresAt == wallNow + 600 && bound.entry.servers.count == 2)
    }

    @Test("holds only for the same owner, run, expiry and entry, before the initial expiry")
    func holding() throws {
        let bound = try #require(DNSAuthorization.bind(activationRead(), subject: subject, now: wallNow))
        #expect(bound.holds(activationRead(), now: wallNow + 1))
        // A replacement never inherits: another run, another process, a renewed expiry.
        #expect(!bound.holds(activationRead(run: runB), now: wallNow + 1))
        #expect(!bound.holds(activationRead(pid: 4343), now: wallNow + 1))
        #expect(!bound.holds(activationRead(expiresAt: wallNow + 900), now: wallNow + 1))
        #expect(!bound.holds(activationRead(servers: ["198.51.100.53"]), now: wallNow + 1))
        #expect(!bound.holds(activationRead(), now: wallNow + 600))
        #expect(!bound.holds(.ownerGone, now: wallNow + 1))
        #expect(!bound.holds(.refused(.degraded), now: wallNow + 1))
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

final class Locked<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value
    init(_ value: Value) { stored = value }
    var value: Value { lock.withLock { stored } }
    func set(_ value: Value) { lock.withLock { stored = value } }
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
        var now: ContinuousClock.Instant { ContinuousClock.now + lock.withLock { offset } }
        func advance(_ by: Duration) { lock.withLock { offset += by } }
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
        let activation = Locked<FixtureActivationRead>(activationRead())
        private let reads = Locked<(@Sendable () -> FixtureActivationRead)?>(nil)
        /// When set, answers every activation read the driver makes.
        var readActivation: (@Sendable () -> FixtureActivationRead)? {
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

        let session: ResolverStoreDouble.Session

        init(render: Bool = true, scriptBody: ((String) -> String)? = nil, withholdKill: Bool = false) throws {
            directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-driver-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            let dumpPath = directory.appendingPathComponent("dump").path
            let dump = DNSDriverTests.primary + (render ? "\n" + DNSDriverTests.rendered : "") + "\n" + DNSDriverTests.scoped
            try dump.write(toFile: dumpPath, atomically: false, encoding: .utf8)
            let scriptPath = directory.appendingPathComponent("tool").path
            let body = scriptBody?(directory.path) ?? "exec /bin/cat '\(dumpPath)'"
            try ("#!/bin/sh\n" + body + "\n").write(toFile: scriptPath, atomically: false, encoding: .utf8)
            guard chmod(scriptPath, 0o755) == 0 else { throw POSIXError(.EPERM) }
            for server in subject.servers {
                let prefix = IPPrefix(rawValue: "\(server.rawValue)/32")!
                routes.selections[.init(prefix: prefix, scope: nil)] = KernelRoute(
                    prefix: IPPrefix(rawValue: "198.51.100.0/24")!, gateway: .link(index: DNSDriverTests.tunnel),
                    interfaceIndex: DNSDriverTests.tunnel, flags: UInt32(RTF_UP))
            }
            let clock = self.clock, journal = self.journal, activation = self.activation, reads = self.reads
            let sections = self.sections, outsideWrites = self.outsideWrites, inside = Locked(false), onSection = self.onSection
            let table = self.table
            table.onWrite = { if !inside.value { outsideWrites.set(outsideWrites.value + 1) } }
            session = store.session()
            let lifecycle = ResolverLifecycle(attempt: DNSDriverTests.attempt, tunnelIndex: DNSDriverTests.tunnel, session: session,
                                              guardTable: table, commit: journal.commit, now: { clock.now })
            let plan = RouteSliceDNSPlan.Plan(servers: subject.servers, serverRoutes: [], matchDomains: subject.domains,
                                              skippedServers: [], skippedDomains: [])
            guard lifecycle.prepare(plan: plan, interfaceName: nil, guards: DNSDriverTests.guards) == .advanced(.guardsReady),
                  case .advanced(.published) = lifecycle.publish(),
                  let authorization = DNSAuthorization.bind(activation.value, subject: subject, now: wallNow)
            else { throw POSIXError(.EINVAL) }
            driver = DNSDriver(
                lifecycle: lifecycle, authorization: authorization, tunnelIndex: DNSDriverTests.tunnel, plannedGuards: DNSDriverTests.guards,
                reader: withholdKill
                    ? ResolverRenderingReader(executable: scriptPath, now: { clock.now }, signal: { _, _ in 0 }, reapGrace: .milliseconds(50))
                    : ResolverRenderingReader(executable: scriptPath, now: { clock.now }),
                dependencies: .init(now: { clock.now }, wallNow: { wallNow }, readActivation: { reads.value?() ?? activation.value },
                                    routes: routes, guardTable: table, inSection: { work in
                                        sections.set(sections.value + 1)
                                        onSection.value?()
                                        inside.set(true); work(); inside.set(false)
                                        return true
                                    }))
            // The setup's own prepare and publish ran before any driver.
            outsideWrites.set(0)
        }

        func start() {
            let driver = self.driver, cleaned = self.cleaned
            Thread { driver.run { cleaned.set($0) } }.start()
        }

        func await(_ condition: () -> Bool, within seconds: Int = 8) -> Bool {
            let limit = ContinuousClock.now + .seconds(seconds)
            while !condition() {
                guard ContinuousClock.now < limit else { return false }
                usleep(10_000)
            }
            return true
        }

        deinit { try? FileManager.default.removeItem(at: directory) }
    }

    @Test("a matching publication becomes configured; teardown then claims it and removes everything")
    func configuredThenTeardown() throws {
        let rig = try Rig()
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsConfigured })
        rig.driver.control.requestStop()
        #expect(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
        #expect(rig.driver.cleanUp())
        #expect(try rig.store.session().helperKeys().isEmpty)
        #expect(rig.table.rows.isEmpty && rig.journal.record == nil && rig.cleaned.value == nil)
    }

    @Test("a lost activation owner revokes the publication before readiness", arguments: [false, true])
    func revoked(replaced: Bool) throws {
        let rig = try Rig(render: false)
        rig.activation.set(replaced ? activationRead(run: runB) : .ownerGone)
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsFailed })
        #expect(rig.driver.lifecycle.state == .dnsFailed(.activationRevoked) || rig.driver.label == .dnsFailed)
        #expect(try rig.store.session().helperKeys().isEmpty)
        #expect(rig.table.rows.isEmpty && rig.journal.record == nil)
        rig.driver.control.requestStop()
        #expect(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
    }

    @Test("authorization lost while a poll collects: that poll's evidence is never accepted")
    func revokedDuringCollection() throws {
        let rig = try Rig()
        // One read sees the owner gone: the first read after the evidence.
        let goneOnce = Locked(false)
        rig.driver.onEvidence = { goneOnce.set(true) }
        rig.readActivation = {
            if goneOnce.value { goneOnce.set(false); return .ownerGone }
            return activationRead()
        }
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsFailed })
        rig.driver.control.requestStop()
        #expect(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
        #expect(rig.driver.lifecycle.acceptedPolls == 0)
        #expect(rig.driver.lifecycle.state == .dnsFailed(.activationRevoked))
    }

    @Test("evidence whose last authorization read ends at the deadline is never graded")
    func lateEvidence() throws {
        let rig = try Rig()
        // The read after the evidence takes past the readiness deadline.
        let late = Locked(false)
        rig.driver.onEvidence = { late.set(true) }
        let clock = rig.clock
        rig.readActivation = {
            if late.value { late.set(false); clock.advance(.seconds(11)) }
            return activationRead()
        }
        rig.start()
        #expect(rig.await { rig.driver.label == .dnsFailed })
        #expect(rig.driver.lifecycle.acceptedPolls == 0)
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
        #expect(rig.driver.lifecycle.acceptedPolls == 0)
        rig.driver.control.requestStop()
        _ = rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now })
    }

    @Test("a stop that arrives during collection: the driver mutates nothing after its read")
    func stopDuringCollection() throws {
        let rig = try Rig()
        let driver = rig.driver
        let stopped = Locked(false)
        driver.onEvidence = { driver.control.requestStop(); stopped.set(true) }
        rig.readActivation = { stopped.value ? .ownerGone : activationRead() }
        rig.start()
        #expect(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
        // No revoke ran: the published entry and both guards wait for the claimant.
        #expect(stopped.value && rig.driver.lifecycle.acceptedPolls == 0)
        #expect(try rig.store.session().helperKeys().count == 1 && rig.table.rows.count == 2)
        #expect(rig.driver.control.claim())
        let clear = rig.driver.cleanUp()
        rig.driver.control.endClaim(verified: clear)
        #expect(clear && rig.table.rows.isEmpty && rig.outsideWrites.value == 0)
    }

    @Test("an authorization already lost stops the poll before any evidence is collected")
    func revokedBeforeCollection() throws {
        let rig = try Rig(scriptBody: { dir in "echo run >> '\(dir)/runs'\nexec /bin/cat '\(dir)/dump'" })
        rig.activation.set(.ownerGone)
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
        #expect(rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now }) == .teardown)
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
        rig.start()
        usleep(400_000)
        #expect(rig.driver.label == .none)
        rig.clock.advance(.seconds(11))
        #expect(rig.await { rig.driver.label == .dnsFailed })
        #expect(try rig.store.session().helperKeys().isEmpty)
        #expect(rig.table.rows.isEmpty && rig.journal.record == nil)
        rig.driver.control.requestStop()
        _ = rig.driver.control.awaitExit(until: .now + .seconds(5), now: { .now })
    }

    @Test("a driver blocked in a poll is fenced at the teardown bound and claims its own cleanup")
    func fencedDriver() throws {
        let rig = try Rig(scriptBody: { dir in "echo $$ > '\(dir)/pid'\nexec /bin/sleep 30" })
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
}
#endif
