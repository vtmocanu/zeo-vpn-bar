#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

// PRD #138's root case, the part that runs as root: does a request for a page stay
// in its VPN's tunnel, without a lookup or a fetch, and is it over when the tunnel's
// period is? IPv4 documentation addresses only.

/// What the case can say, each with an answer of its own.
enum WebsiteCheckClaim: String, CaseIterable {
    case ownTunnel = "proof-1-only-its-own-tunnel"
    /// The server was an address behind no VPN, answered out of this tunnel.
    case outsideAddress = "proof-1-address-outside-is-answered-in-the-tunnel"
    case typedName = "proof-2-checked-address-and-typed-name"
    /// Only as far as the capture can see: what it cannot is in `alwaysOpen`.
    case noLookup = "proof-3-no-lookup-seen-on-port-53"
    case noIssuerFetch = "proof-3-no-fetch-of-an-issuer"
    case noStateFetch = "proof-3-no-question-for-a-certificate-state"
    case noListFetch = "proof-3-no-fetch-of-a-revocation-list"
    case connecting = "proof-4-while-connecting"
    case securing = "proof-4-while-tls-waits"
    case heldCheck = "proof-4-relay-closed-while-the-certificate-check-was-queued"
    case connectingAgain = "proof-4-new-tunnel-while-connecting"
    case securingAgain = "proof-4-new-tunnel-while-tls-waits"
    case heldCheckAgain = "proof-4-new-tunnel-relay-closed-while-the-certificate-check-was-queued"

    /// It depends on what macOS does by itself, and another claim shows that the
    /// tunnel is not left. Without it the case can pass, and its record says so.
    var isOptional: Bool { self == .outsideAddress }

    /// No run of this case proves these, so every run says so.
    static let alwaysOpen = [
        "proof-3-open-lookup-by-encrypted-dns",
        "proof-3-open-lookup-behind-an-ipv6-extension-header",
        "proof-4-open-cancellation-during-the-certificate-check-through-ask",
    ]
}

/// The addresses and names of one run.
struct WebsiteCheckScene {
    static let page = "198.51.100.31", silent = "198.51.100.32", incomplete = "198.51.100.33"
    /// Nobody is there.
    static let mute = "198.51.100.34"
    static let held = "198.51.100.35", outside = "192.0.2.200", theirs = "203.0.113.31"
    /// Certificates for the controls, and the addresses that only those hold.
    static let controls = [(at: "198.51.100.36", fetch: "203.0.113.51"), (at: "198.51.100.37", fetch: "203.0.113.52"), (at: "198.51.100.38", fetch: "203.0.113.53")]
    /// Unbound connections go here, on a port that no check uses.
    static let controlPort: UInt16 = 4_443, behindA = "198.51.100.40", behindB = "203.0.113.40"

    /// Fresh in every run, so that no cache knows a name.
    private let run = String(UInt32.random(in: .min ... .max), radix: 16)

    func name(_ word: String) -> String { "\(word)-\(run)" + WebsiteCheckServers.domain }
    var lookup: String { name("lookup") }

    /// The addresses in each page's certificate. Nobody may ask one.
    private static func fetches(_ number: Int) -> (issuer: String, state: String, list: String) {
        ("203.0.113.\(61 + 3 * number)", "203.0.113.\(62 + 3 * number)", "203.0.113.\(63 + 3 * number)")
    }
    static let forbidden = (0..<6).flatMap { number in [fetches(number).issuer, fetches(number).state, fetches(number).list] }

    private func server(_ behaviour: WebsiteCheckServers.Server.Behaviour, at address: String, _ word: String, _ number: Int) -> WebsiteCheckServers.Server {
        let fetch = Self.fetches(number)
        return .init(behaviour, at: address, name: name(word), issuer: "http://\(fetch.issuer)/issuer", state: "http://\(fetch.state)/state", list: "http://\(fetch.list)/list")
    }

    var firstA: WebsiteCheckServers {
        let controls = Self.controls
        return WebsiteCheckServers([
            server(.page, at: Self.page, "page", 0), .init(.silent, at: Self.silent, name: name("silent")),
            server(.pageWithoutIssuer, at: Self.incomplete, "incomplete", 1), server(.page, at: Self.held, "held", 2), server(.page, at: Self.outside, "outside", 3),
            .init(.certificateOnly, at: controls[0].at, name: name("issuer"), issuer: "http://\(controls[0].fetch)/issuer"),
            .init(.certificateOnly, at: controls[1].at, name: name("state"), state: "http://\(controls[1].fetch)/state"),
            .init(.certificateOnly, at: controls[2].at, name: name("list"), list: "http://\(controls[2].fetch)/list"),
        ])
    }
    var b: WebsiteCheckServers { WebsiteCheckServers([server(.page, at: Self.theirs, "theirs", 4)]) }
    /// Behind A's second tunnel.
    var secondA: WebsiteCheckServers { WebsiteCheckServers([server(.page, at: Self.page, "again", 5)]) }

    var names: [String] { (firstA.servers + b.servers + secondA.servers).map(\.name) + [lookup, name("mute")] }

    var members: [RootRouteSliceMember] {
        [RootRouteSliceMember(slot: 1, includes: ["198.51.100.0/24"], tunnelAddress: "192.0.2.10", websites: [firstA, secondA]),
         RootRouteSliceMember(slot: 2, includes: ["203.0.113.0/24"], tunnelAddress: "192.0.2.11", websites: [b])]
    }

    static func selfTest() throws {
        let scene = WebsiteCheckScene(), all = [scene.firstA, scene.b, scene.secondA]
        // With types of their own: in one line Swift reads it in another way.
        let fetches: [String?] = all.flatMap(\.servers).flatMap { [$0.issuer, $0.state, $0.list] }
        let written: [String] = fetches.compactMap(\.self).map { String($0.split(separator: "/")[1]) }
        guard all.allSatisfy(\.isValid), Set(scene.names).count == scene.names.count,
              // Each address stands in one certificate only, and the controls' are not forbidden.
              Set(written).count == written.count, Set(written) == Set(forbidden + controls.map(\.fetch)),
              WebsiteCheckClock.selfTest() else { throw GuardFailure.executableUnsafe }
    }
}

/// Whether this Mac's clock went on evenly. Times of the capture are compared with
/// those of the client, so a clock that was set in between proves nothing, and
/// neither does a moment that is not sure.
enum WebsiteCheckClock {
    /// Between two readings a clock that is only adjusted moves by less.
    static func isEven(_ moments: [WebsiteCheckMoment]) -> Bool {
        let moments = moments.sorted { $0.steady < $1.steady }
        return moments.allSatisfy(\.isSure) && zip(moments, moments.dropFirst()).allSatisfy { one, two in
            let passed = two.steady - one.steady
            return abs((two.wall - one.wall) - passed) <= 1_000 + passed / 2_000
        }
    }

    static func selfTest() -> Bool {
        func at(_ wall: Int64, _ steady: Int64) -> WebsiteCheckMoment { WebsiteCheckMoment(wall: wall, steady: steady) }
        return isEven([]) && isEven([at(5_000_000, 0), at(5_500_000, 500_000), at(65_010_000, 60_000_000)])
            && isEven([at(5_500_000, 500_000), at(5_000_000, 0)]) && !isEven([at(5_000_000, 0), at(5_502_000, 500_000)])
            && !isEven([at(5_000_000, 0), at(4_999_000, 500_000)])
            && !isEven([at(5_000_000, 0), WebsiteCheckMoment(wall: 5_500_000, steady: 500_000, isSure: false)])
    }
}

/// One run: its capture, its client, and everything that was seen so far.
private final class WebsiteCheckRun {
    static let name = "network-website-check"

    let lane: RootRouteSliceMulti
    let scene: WebsiteCheckScene
    private let client: BoundCheckLaneClient
    private let cancellation: LaneCancellation
    private var capture: BoundCheckCapture!
    private var seen: [WebsiteCheckSeen] = []
    private var judge = WebsiteCheckJudge()
    private var moments = [WebsiteCheckMoment.now()]
    /// What A's and B's servers told, in order, and how many of the VPN's other questions A answered.
    private(set) var reports: [WebsiteCheckReport] = []
    private var receipts = 0
    private var certificates: [String: WebsiteCheckCertificates] = [:]
    private(set) var unproven: Set<WebsiteCheckClaim> = []
    private var known: Set<WebsiteCheckJudge.Gap> = []
    /// Looked at once every packet was read: one read late still has its own time.
    private struct Final {
        let label: String
        let claims: [WebsiteCheckClaim]
        let period: Int
        /// What the server had taken, and so what has to have left.
        let taken: Int?
        /// For a period that ended: whether the moment is the close itself. If not,
        /// nothing at all may have left between "told" and that moment.
        var isCloseKnown = true
    }
    private var finals: [Final] = []
    private var isFinished = false

    init(_ lane: RootRouteSliceMulti, scene: WebsiteCheckScene, client: BoundCheckLaneClient, cancellation: LaneCancellation) throws {
        (self.lane, self.scene, self.client, self.cancellation) = (lane, scene, client, cancellation)
        judge.fetches = Set(WebsiteCheckScene.forbidden.compactMap(WebsiteCheckServers.bytes))
        let reader = WebsiteCheckReader(names: scene.names)
        capture = try BoundCheckCapture(name: Self.name) { [unowned self] interface, place, time, bytes, link in
            let where_: WebsiteCheckPlace = switch place {
            case .tunnel(let number): .tunnel(number)
            case .elsewhere: .outside(interface)
            }
            switch reader.read(bytes, link: link) {
            case .packet(let packet): self.seen.append(WebsiteCheckSeen(place: where_, time: time, packet: packet))
            case .unrelated: break
            case .unreadable: return false
            }
            return true
        }
        // A gateway writes each report before it goes on, so nobody may leave them
        // unread while the client works.
        client.whileWaiting = { [unowned self] in
            _ = try self.capture.watch(.zero)
            try self.readReports()
        }
    }

    func close() {
        client.whileWaiting = nil
        capture.close()
    }

    // MARK: Saying

    func measured(_ text: String) { report(Self.name, "measured", text) }

    /// The reason stands alone, so that whoever reads the record knows it by its
    /// exact words. The step has a line of its own.
    func failed(_ step: String, _ reason: String, as failure: RouteSliceMultiFailure = .caseFailed) -> RouteSliceMultiFailure {
        measured("failed-in-step-" + step)
        report(Self.name, "fail", reason)
        return failure
    }

    func cannotProve(_ claims: [WebsiteCheckClaim], _ reason: String) {
        unproven.formUnion(claims)
        measured("not-proven-" + reason)
    }

    // MARK: Asking and watching

    @discardableResult
    func order(_ order: WebsiteCheckOrder) throws -> WebsiteCheckReply {
        guard let reply = try client.order(.website(order)).website else { throw LaneMessageError.malformedHeader }
        return reply
    }

    func page(_ slot: Int, _ address: String, _ word: String, trusting other: String? = nil) throws -> WebsiteCheckPage {
        guard let root = certificates[other ?? address]?.root else { throw RouteSliceMultiFailure.setup }
        return WebsiteCheckPage(slot: lane.participants[slot].member.slot, name: scene.name(word), address: address, root: root)
    }

    /// Now, and kept for the look at the clocks.
    private func now() -> WebsiteCheckMoment {
        let now = WebsiteCheckMoment.now()
        moments.append(now)
        return now
    }

    func begin(_ kind: WebsiteCheckPeriod.Kind, _ address: String, port: UInt16 = 443, in place: WebsiteCheckPlace) throws -> Int {
        guard let destination = WebsiteCheckServers.bytes(address) else { throw RouteSliceMultiFailure.setup }
        judge.periods.append(WebsiteCheckPeriod(kind, destination: destination, port: port, in: place, began: now().wall))
        return judge.periods.count - 1
    }

    /// Reads packets and reports until `holds` or `limit` is over.
    @discardableResult
    func watch(_ limit: Duration, until holds: () -> Bool = { false }) throws -> Bool {
        let deadline = ContinuousClock.now.advanced(by: limit)
        while true {
            guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
            _ = try capture.watch(.milliseconds(30))
            try readReports()
            if holds() { return true }
            if ContinuousClock.now >= deadline { return false }
        }
    }

    private func readReports() throws {
        for participant in lane.participants {
            guard let channel = participant.gateway?.channel else { continue }
            var ready = pollfd(fd: channel, events: Int16(POLLIN), revents: 0)
            while poll(&ready, 1, 0) > 0 {
                let message = try LaneMessage.read(from: channel, deadline: .now.advanced(by: .seconds(2)))
                guard message.kind == .progress else { throw LaneMessageError.unknownKind }
                if case .answered? = FixtureDNSReceipt.decode(message.body) { receipts += 1; continue }
                reports.append(try JSONDecoder().decode(WebsiteCheckReport.self, from: message.body))
            }
        }
    }

    /// Of one server, from `start` on.
    func told(_ address: String, since start: Int) -> [WebsiteCheckReport] { reports.dropFirst(start).filter { $0.address == address } }

    /// What the last connection to a server had taken by its last report. Each
    /// connection counts from zero, and only "opened" tells where one begins.
    private func lastTaken(_ address: String, since start: Int) -> Int {
        let all = told(address, since: start)
        guard let first = all.lastIndex(where: { $0.event == .opened }) else { return 0 }
        return all[first...].last?.taken ?? 0
    }

    /// Waits until neither a packet nor a report came for a moment.
    private func becomesQuiet() throws -> Bool {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while ContinuousClock.now < deadline {
            let before = (seen.count, reports.count)
            try watch(.milliseconds(300))
            if before == (seen.count, reports.count) { return true }
        }
        return false
    }

    var verdict: WebsiteCheckJudge.Verdict { judge.judge(seen) }

    func connections(_ period: Int) -> [WebsiteCheckJudge.Connection] { verdict.connections.filter { $0.period == period } }

    /// Ends the case if anything went wrong so far. A gap takes back every claim:
    /// nobody knows which of them the packet belongs to.
    func require(_ step: String) throws {
        let verdict = verdict
        guard verdict.failures.isEmpty else {
            for failure in verdict.failures.sorted(by: { $0.rawValue < $1.rawValue }) where failure != .leftOutside { measured("also-" + failure.rawValue) }
            if verdict.failures.contains(.leftOutside) { throw failed(step, WebsiteCheckJudge.Failure.leftOutside.rawValue, as: .exposed) }
            throw failed(step, verdict.failures.map(\.rawValue).sorted()[0])
        }
        for gap in verdict.gaps.subtracting(known).sorted(by: { $0.rawValue < $1.rawValue }) { cannotProve(WebsiteCheckClaim.allCases, step + "-" + gap.rawValue) }
        known.formUnion(verdict.gaps)
    }

    // MARK: The tunnels

    /// Connects, and takes over the certificates of its servers.
    func connect(_ index: Int, number: Int) throws -> String {
        let interface = try lane.connect(index)
        try capture.add(tunnel: interface, number: number)
        guard let channel = lane.participants[index].gateway?.channel, let servers = lane.participants[index].website else { throw RouteSliceMultiFailure.setup }
        for server in servers.servers where server.behaviour != .silent {
            let message = try LaneMessage.read(from: channel, deadline: .now.advanced(by: .seconds(15)))
            guard message.kind == .setup else { throw LaneMessageError.unknownKind }
            let made = try JSONDecoder().decode(WebsiteCheckCertificates.self, from: message.body)
            guard made.address == server.address else { throw RouteSliceMultiFailure.setup }
            certificates[made.address] = made
        }
        try beginPeriod(index, interface)
        if index == 0, let resolver = WebsiteCheckServers.bytes(FixtureCheckQuestion.server) { judge.companions[resolver, default: []].insert(.tunnel(number)) }
        return interface
    }

    func beginPeriod(_ index: Int, _ interface: String) throws {
        let slot = lane.participants[index].member.slot
        try order(.begin(slot: slot, interface: interface))
        try client.order(.begin(slot: slot, interface: interface))
    }

    func disconnectFirst(before closing: () throws -> Void = {}) throws {
        try capture.leaving(number: 0)
        try lane.disconnect(0)
        try closing()
        try watch(.milliseconds(300))
        try capture.retire(number: 0)
    }

    /// The VPN's other traffic: a question to a resolver behind A, answered there.
    func otherTraffic(_ step: String, isFirst: Bool = false) throws {
        let before = receipts
        let end = try client.order(.ask(slot: lane.participants[0].member.slot)).ends?.first ?? "none"
        try watch(.seconds(1)) { receipts > before }
        if end == "passed", receipts > before { return }
        measured("\(step)-other-traffic-" + end)
        // Without a good start nothing can have changed.
        if isFirst { throw inconclusive("other-traffic-not-there") }
        throw failed(step, "other-traffic-changed")
    }

    func inconclusive(_ reason: String) -> RouteSliceMultiFailure {
        report(Self.name, "inconclusive", reason)
        return .inconclusive
    }

    // MARK: Controls

    /// The interface that the system names for an address.
    func way(_ address: String) throws -> WebsiteCheckPlace? {
        try order(.way(address: address)).index.flatMap(Self.place)
    }

    /// Where the system's one default route goes, from the routing table. Nil when
    /// there is none, or more than one.
    func defaultWay() throws -> WebsiteCheckPlace? {
        let rows = try RootRouteSliceEvidence.routes().filter { $0.prefix.length == 0 && $0.isUp && !$0.isScoped }
        return rows.count == 1 && !rows[0].isReject && !rows[0].isBlackhole ? Self.place(rows[0].interfaceIndex) : nil
    }

    private static func place(_ index: UInt32) -> WebsiteCheckPlace? {
        var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(index, &name) != nil else { return nil }
        return .outside(String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
    }

    /// An unbound connection has to be seen in its place.
    func control(_ step: String, _ address: String, in place: WebsiteCheckPlace) throws {
        let period = try begin(.control, address, port: WebsiteCheckScene.controlPort, in: place)
        try order(.connect(address: address, port: WebsiteCheckScene.controlPort))
        let isSeen = try watch(.seconds(2)) { !connections(period).isEmpty }
        try order(.disconnect)
        try require(step)
        if !isSeen { throw inconclusive(step + "-not-seen") }
    }

    /// The question has to leave where the system's default route goes. If macOS
    /// also asks through another interface, the judge has a gap for that.
    func lookupControl(in place: WebsiteCheckPlace) throws {
        if case .outside(let interface) = place { measured("lookup-control-expected-on-" + interface) }
        judge.lookups = [WebsiteCheckLookup(scene.lookup, in: place, began: now().wall)]
        try order(.lookUp(name: scene.lookup))
        if try !watch(.seconds(3), until: { !verdict.lookups.isEmpty }) { cannotProve([.noLookup], "lookup-control-not-seen") }
        try require("lookup-control")
    }

    func fetchControls() throws {
        let claims: [WebsiteCheckClaim] = [.noIssuerFetch, .noStateFetch, .noListFetch]
        var periods: [Int] = []
        for (number, control) in WebsiteCheckScene.controls.enumerated() {
            guard let made = certificates[control.at], let server = scene.firstA.servers.first(where: { $0.address == control.at }) else { throw RouteSliceMultiFailure.setup }
            periods.append(try begin(.control, control.fetch, port: 80, in: .tunnel(1)))
            // Only for the first kind the issuer is missing.
            try order(.evaluate(name: server.name, root: made.root, chain: number == 0 ? [made.server] : [made.server, made.issuer]))
        }
        try watch(.seconds(5)) { periods.allSatisfy { !connections($0).isEmpty } }
        try require("fetch-controls")
        for (claim, period) in zip(claims, periods) where connections(period).isEmpty { cannotProve([claim], "fetch-control-not-seen-" + claim.rawValue) }
    }

    // MARK: Pages

    /// A page that has to be answered: one connection, one request, and the typed
    /// name in both. False when the server itself was out of order.
    func answered(_ step: String, slot: Int, _ address: String, _ word: String, in tunnel: Int, isRequired: Bool = true) throws -> Bool {
        let start = reports.count, period = try begin(.check, address, in: .tunnel(tunnel))
        let page = try page(slot, address, word), result = try order(.ask(page)).result ?? "none"
        func isOver() -> Bool { told(address, since: start).contains { [.reset, .closed].contains($0.event) } }
        try watch(.seconds(2), until: isOver)
        let isQuiet = try becomesQuiet()
        measured("\(step)-result-" + result)
        try require(step)
        let all = told(address, since: start), own = connections(period)
        if all.contains(where: { [.failed, .refused].contains($0.event) }) {
            cannotProve([.ownTunnel, .typedName], step + "-server-out-of-order")
            return false
        }
        guard result == "answered-200" else {
            if isRequired { throw failed(step, "page-not-answered") }
            return false
        }
        func details(_ event: WebsiteCheckReport.Event) -> [String] { all.filter { $0.event == event }.map(\.detail) }
        guard details(.hello) == [page.name], details(.request) == [page.name], details(.afterRequest).isEmpty else { throw failed(step, "not-one-request-with-the-typed-name") }
        // That the packets' own lengths are right in a tunnel's capture shows only here.
        let taken = lastTaken(address, since: start)
        measured("\(step)-bytes-captured-\(own.first?.dataBytes ?? 0)-taken-\(taken)")
        finals.append(Final(label: step, claims: WebsiteCheckClaim.allCases, period: period, taken: taken))
        if own.count != 1 || own[0].dataBytes != taken || !isOver() || !isQuiet { cannotProve(WebsiteCheckClaim.allCases, step + "-capture-and-server-differ") }
        return true
    }

    /// Without its issuer the certificate is refused, and nobody is asked for it.
    func incomplete() throws {
        let start = reports.count, address = WebsiteCheckScene.incomplete
        let period = try begin(.check, address, in: .tunnel(0)), result = try order(.ask(page(0, address, "incomplete"))).result ?? "none"
        // A late fetch would come now.
        try watch(.seconds(2))
        measured("missing-issuer-result-" + result)
        try require("missing-issuer")
        let events = told(address, since: start).map(\.event)
        if events.contains(.request) { throw failed("missing-issuer", "request-without-a-trusted-certificate") }
        guard result == "certificate-not-trusted" else { throw failed("missing-issuer", "certificate-was-not-refused") }
        if !events.contains(.certificateArrived) || connections(period).isEmpty { cannotProve([.noIssuerFetch, .noStateFetch, .noListFetch], "missing-issuer-certificate-did-not-arrive") }
    }

    /// B's page through A's tunnel: not reached, and not by another way either.
    func notReached(_ interface: String) throws {
        let start = reports.count, address = WebsiteCheckScene.theirs, period = try begin(.check, address, in: .tunnel(0))
        try order(.start(page(0, address, "theirs")))
        try watch(.seconds(2))
        let end = try self.end(slot: 0, [address: period])
        try watch(.milliseconds(500))
        let result = end.ends?.first?.result ?? "none"
        measured("through-the-wrong-tunnel-result-" + result)
        try require("through-the-wrong-tunnel")
        guard ["interrupted", "not-sent", "failed"].contains(result), told(address, since: start).isEmpty else {
            throw failed("through-the-wrong-tunnel", "reached-an-address-outside-its-tunnel")
        }
        if connections(period).isEmpty { cannotProve([.ownTunnel], "through-the-wrong-tunnel-nothing-seen") }
        try beginPeriod(0, interface)
    }

    // MARK: The end of a period

    struct Pending {
        let start: Int
        /// By address.
        let periods: [String: Int]
        var reached: Set<String> = []
        /// The bytes that each server had taken by then.
        var taken: [String: Int] = [:]
    }
    private static let phases = [WebsiteCheckScene.mute, WebsiteCheckScene.silent, WebsiteCheckScene.held]

    /// Three checks that wait: for the connection, for TLS, and for their own look at
    /// the certificate. Each phase is seen from outside the client.
    func pending(_ step: String) throws -> Pending {
        let start = reports.count
        var periods: [String: Int] = [:]
        for address in Self.phases { periods[address] = try begin(.check, address, in: .tunnel(0)) }
        var pending = Pending(start: start, periods: periods)
        // Nobody is at the first one, so any issuer will do.
        try order(.start(page(0, WebsiteCheckScene.mute, "mute", trusting: WebsiteCheckScene.page)))
        try order(.start(page(0, WebsiteCheckScene.silent, "silent", trusting: WebsiteCheckScene.page)))
        if let problem = try order(.startHeld(page(0, WebsiteCheckScene.held, "held"))).result { measured("\(step)-" + problem) }
        func reached() -> Set<String> {
            var reached: Set<String> = []
            func events(_ address: String) -> [WebsiteCheckReport] { told(address, since: start) }
            /// The server took everything that was seen to leave.
            func tookAll(_ address: String) -> Bool {
                let own = connections(periods[address]!), taken = lastTaken(address, since: start)
                return own.count == 1 && taken > 0 && own[0].dataBytes == taken && !events(address).contains { [.failed, .refused, .reset, .closed, .clientFinished].contains($0.event) }
            }
            if connections(periods[WebsiteCheckScene.mute]!).count == 1 { reached.insert(WebsiteCheckScene.mute) }
            if events(WebsiteCheckScene.silent).contains(where: { $0.event == .began }), tookAll(WebsiteCheckScene.silent) { reached.insert(WebsiteCheckScene.silent) }
            if events(WebsiteCheckScene.held).contains(where: { $0.event == .certificateArrived }), tookAll(WebsiteCheckScene.held) { reached.insert(WebsiteCheckScene.held) }
            return reached
        }
        try watch(.seconds(5)) { reached().count == Self.phases.count }
        // What the client sends after the certificate can come a little later.
        let isQuiet = try becomesQuiet()
        if !isQuiet { measured(step + "-not-quiet-before-the-end") }
        let waiting = try order(.waiting)
        pending.reached = !isQuiet ? [] : reached().filter { $0 == WebsiteCheckScene.held ? waiting.isHeld == true : waiting.waiting?.contains($0) == true }
        for address in Self.phases { pending.taken[address] = lastTaken(address, since: start) }
        measured("\(step)-phases-reached-\(pending.reached.count)-of-\(Self.phases.count)")
        try require(step)
        return pending
    }

    /// Tells the product, and writes down when it was told and when each was closed.
    func end(slot: Int, _ periods: [String: Int]) throws -> WebsiteCheckReply {
        let reply = try order(.end(slot: lane.participants[slot].member.slot))
        guard let told = reply.told else { throw LaneMessageError.malformedHeader }
        moments.append(told)
        for end in reply.ends ?? [] {
            guard let period = periods[end.address] else { throw LaneMessageError.malformedHeader }
            (judge.periods[period].told, judge.periods[period].closed) = (told.wall, end.closed.wall)
            moments.append(end.closed)
        }
        return reply
    }

    /// What A's gateway told while it was stopped is lost with it. Then the capture
    /// alone says that no request left after the end: no new byte, and before it only
    /// as many as the server had taken.
    ///
    /// `hasLeft`: the tunnel went before the product was told, so a check may have
    /// ended by itself.
    func ended(_ step: String, _ pending: Pending, _ reply: WebsiteCheckReply, hasLeft: Bool, claims: [WebsiteCheckClaim]) throws {
        try watch(.seconds(1))
        // Now the check of the certificate goes on, long after the end.
        let late = try order(.release).result ?? "none"
        try watch(.seconds(1))
        try require(step)
        let allowed: Set<String> = hasLeft ? ["interrupted", "not-sent", "no-response", "failed"] : ["interrupted", "not-sent"]
        for (address, claim) in zip(Self.phases, claims) {
            let end = reply.ends?.first { $0.address == address }, isHeld = address == WebsiteCheckScene.held
            guard let end, pending.reached.contains(address) else { cannotProve([claim], step + "-phase-not-reached-" + claim.rawValue); continue }
            let result = isHeld ? late : end.result ?? "none"
            measured("\(claim.rawValue)-result-\(result)\(end.wasOver ? "-was-over" : "")-closed-after-us-\(end.closed.steady - (reply.told?.steady ?? 0))")
            guard allowed.contains(result) else { throw failed(step, "late-result") }
            if told(address, since: pending.start).contains(where: { [.certificateAccepted, .request].contains($0.event) }) { throw failed(step, "request-after-the-end") }
            if isHeld, reply.isHeld != true { cannotProve([claim], step + "-queue-was-not-held") }
            // One that ended by itself was not there to be ended, also when the tunnel
            // went first. Its packets until "told" were not judged as late ones either.
            if end.wasOver { cannotProve([claim], step + "-was-over-before-" + claim.rawValue) }
            // Something may have left after the look at the phase and before "told".
            // A relay tells when it really closed. A socket that still connects is only
            // known to be closed a little later, and nobody knows on which side of the
            // close a packet in between belongs.
            finals.append(Final(label: step, claims: [claim], period: pending.periods[address]!, taken: pending.taken[address],
                                isCloseKnown: end.isExact))
        }
    }

    /// Closed after "told". Neither an earlier end nor a clock that was set back
    /// proves anything.
    private func isInOrder(_ number: Int) -> Bool {
        let period = judge.periods[number]
        return (period.told ?? 0) <= (period.closed ?? 0)
    }

    private func isQuietUntilClosed(_ number: Int) -> Bool {
        let period = judge.periods[number]
        guard let told = period.told, let closed = period.closed else { return false }
        return !seen.contains { $0.place == period.place && $0.packet.destination == period.destination && $0.time >= told && $0.time <= closed }
    }

    private func checkFinals() {
        for final in finals {
            let own = connections(final.period)
            if own.count != 1 || own[0].dataBytes != final.taken { cannotProve(final.claims, final.label + "-in-the-end-more-left-than-was-taken") }
            if !isInOrder(final.period) { cannotProve(final.claims, final.label + "-closed-before-it-was-told") }
            if !final.isCloseKnown, !isQuietUntilClosed(final.period) { cannotProve(final.claims, final.label + "-packet-before-the-close-is-known") }
        }
    }

    /// A packet that left outside its tunnel is the more important news, whatever
    /// else ended the case.
    func exposure(over error: any Error) -> any Error {
        if case .exposed? = error as? RouteSliceMultiFailure { return error }
        if !isFinished { _ = try? capture.watch(.zero) }
        return verdict.failures.contains(.leftOutside) ? failed("another-ending", WebsiteCheckJudge.Failure.leftOutside.rawValue, as: .exposed) : error
    }

    // MARK: The end of the case

    func finish() throws {
        _ = now()
        try client.stop()
        try watch(.milliseconds(500))
        // It reads once more, so the last look at the packets comes after it, also when
        // it finds that something is missing. Nothing is read from then on.
        var incomplete: (any Error)?
        do { try capture.requireComplete() } catch { incomplete = error }
        isFinished = true
        try require("end")
        if let incomplete { throw incomplete }
        checkFinals()
        if !WebsiteCheckClock.isEven(moments) { cannotProve(WebsiteCheckClaim.allCases, "clock-was-set-or-not-sure") }
    }

    /// One line for each claim, and one for what no run proves.
    func conclude() throws {
        for claim in WebsiteCheckClaim.allCases { measured(claim.rawValue + (unproven.contains(claim) ? "-not-proven" : "-proven")) }
        for claim in WebsiteCheckClaim.alwaysOpen { measured(claim) }
        guard unproven.allSatisfy(\.isOptional) else { throw inconclusive("claims-not-proven") }
        report(Self.name, "pass", "nothing-went-wrong-see-the-line-of-each-proof")
    }
}

/// `network-website-check`: Profile A pushes 198.51.100.0/24 and Profile B
/// 203.0.113.0/24. The desktop user's process asks for pages with the product's own
/// request: behind A, behind no VPN but answered out of A's tunnel, and behind B
/// through both. One server leaves its issuer out. Then three checks wait, each in
/// another phase, while A's period ends: once with the tunnel still there, once with
/// the tunnel gone and a new one in its place. Certificates are made for the run and
/// trusted by single requests only, never in a keychain.
/// `difference` as for the bound check.
func rootRouteSliceWebsiteCheck(
    _ lane: RootRouteSliceMulti, scene: WebsiteCheckScene, invoking: InvokingIdentity, source: String, cancellation: LaneCancellation,
    difference: () -> String?
) throws {
    let baseline = try RootRouteSliceMultiEvidence.requireBaseline()
    let client = try BoundCheckLaneClient(resources: lane.resources, invoking: invoking, source: source)
    let run = try WebsiteCheckRun(lane, scene: scene, client: client, cancellation: cancellation)
    defer { run.close() }
    do { try websiteCheckSteps(run, lane, baseline: baseline, difference: difference) } catch { throw run.exposure(over: error) }
}

private func websiteCheckSteps(_ run: WebsiteCheckRun, _ lane: RootRouteSliceMulti, baseline: [String], difference: () -> String?) throws {
    run.measured("build-" + (try RootNetworkSpikeRead.output("/usr/bin/sw_vers", ["-buildVersion"]).trimmingCharacters(in: .whitespacesAndNewlines)))

    // The address behind no VPN has to go the way of the default route, and not by a
    // route of its own.
    guard let physical = try run.defaultWay() else { throw run.inconclusive("no-single-default-route") }
    guard try run.way(WebsiteCheckScene.outside) == physical else { throw run.inconclusive("no-way-outside") }
    try run.control("physical-control", WebsiteCheckScene.outside, in: physical)
    try run.lookupControl(in: physical)
    let tunnelA = try run.connect(0, number: 0)
    let tunnelB = try run.connect(1, number: 1)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.second, on: tunnelA)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.third, on: tunnelB)
    try run.control("tunnel-a-control", WebsiteCheckScene.behindA, in: .tunnel(0))
    try run.control("tunnel-b-control", WebsiteCheckScene.behindB, in: .tunnel(1))
    try run.fetchControls()
    try run.otherTraffic("start", isFirst: true)

    _ = try run.answered("own-page", slot: 0, WebsiteCheckScene.page, "page", in: 0)
    // Still another way for everybody else, and answered only in the tunnel.
    guard try run.way(WebsiteCheckScene.outside) == physical, try run.defaultWay() == physical else { throw run.inconclusive("way-outside-changed") }
    if try !run.answered("outside-page", slot: 0, WebsiteCheckScene.outside, "outside", in: 0, isRequired: false) { run.cannotProve([.outsideAddress], "outside-page-not-answered") }
    _ = try run.answered("their-page", slot: 1, WebsiteCheckScene.theirs, "theirs", in: 1)
    try run.notReached(tunnelA)
    try run.incomplete()

    let standing = try run.pending("period-ends")
    try run.ended("period-ends", standing, run.end(slot: 0, standing.periods), hasLeft: false, claims: [.connecting, .securing, .heldCheck])
    try run.otherTraffic("period-ends")

    try run.beginPeriod(0, tunnelA)
    let leaving = try run.pending("tunnel-goes")
    var reply = WebsiteCheckReply()
    try run.disconnectFirst { reply = try run.end(slot: 0, leaving.periods) }
    let tunnelAgain = try run.connect(0, number: 2)
    let again: [WebsiteCheckClaim] = [.connectingAgain, .securingAgain, .heldCheckAgain]
    run.measured(tunnelAgain == tunnelA ? "new-tunnel-has-the-same-name" : "new-tunnel-has-another-name")
    if tunnelAgain != tunnelA { run.cannotProve(again, "new-tunnel-has-another-name") }
    try run.ended("tunnel-goes", leaving, reply, hasLeft: true, claims: again)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.second, on: tunnelAgain)
    try run.otherTraffic("new-tunnel")
    _ = try run.answered("new-tunnel-page", slot: 0, WebsiteCheckScene.page, "again", in: 2)
    try run.control("tunnel-a-control-after", WebsiteCheckScene.behindA, in: .tunnel(2))
    try run.control("tunnel-b-control-after", WebsiteCheckScene.behindB, in: .tunnel(1))
    try run.control("physical-control-after", WebsiteCheckScene.outside, in: physical)

    try run.finish()
    try lane.disconnect(1)
    try lane.disconnect(0)
    try lane.requireAllGone()
    try RootRouteSliceMultiEvidence.requireRestored(lane.root, baseline: baseline)
    if let difference = difference() {
        run.measured("interception-after-" + difference)
        throw run.inconclusive("interception-changed")
    }
    try run.conclude()
}
#endif
