#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import VPNCore
@testable import ZeoVPNHelperCore

extension RootRouteSliceMultiCases {
    static let silentDNS = [RootRouteSliceMember(slot: 1, includes: [RootDNSFixture.include], tunnelAddress: "192.0.2.10", silencesDNS: true)]
}

let rootRouteSliceSilentDNSReason =
    "names-answered-then-silent-without-a-wrong-answer-or-a-question-outside-the-tunnel-then-answered-again-vpn-unchanged"

/// What the case's observations mean. Pure, so the lane's self-test checks it.
enum SilentDNSJudge {
    static let grace = Int(SilentDNSClient.degraded.components.seconds) * 1_000

    enum Verdict: Equatable { case asExpected, wrong(String), notShown(String) }

    /// The rounds while the server is silent: it must be known as silent, the
    /// rest of the tunnel must work, and nobody may ask for a reconnect.
    static func silence(_ rounds: [SilentDNSRound]) -> Verdict {
        guard rounds.allSatisfy({ $0.answer != .notAsked }) else { return .notShown("app-question-not-sent") }
        guard rounds.allSatisfy({ $0.answer == .silent }) else { return .wrong("app-question-answered") }
        guard rounds.allSatisfy(\.hasEcho) else { return .wrong("other-service-in-the-tunnel-not-reached") }
        guard rounds.allSatisfy({ $0.step == .none }) else { return .wrong("app-would-reconnect") }
        // The client gave the app's judgement the same moment as it measured.
        for round in rounds where round.isDegraded != (round.silentMilliseconds >= grace) {
            return .wrong(round.isDegraded ? "app-would-warn-too-early" : "app-would-not-warn")
        }
        return .asExpected
    }

    /// Rounds on both sides of the time after which the app warns.
    static func showsGrace(_ rounds: [SilentDNSRound]) -> Bool { rounds.contains { !$0.isDegraded } && rounds.contains(where: \.isDegraded) }

    /// What a name that is not the VPN's showed: no answer in time is wrong,
    /// while an answer whose question nobody saw proves nothing.
    static func otherName(_ outcome: NetworkSpikeLookupOutcome, isQuick: Bool, hasLeft: Bool) -> Verdict {
        // The other name exists nowhere, and for such a name the system's own handle says "no data": an answer
        // that came back. Measured as the user, with a resolver file naming a loopback answerer: an answer with no
        // record is "no data"; SERVFAIL, REFUSED, a closed port and silence are a temporary failure, the last two
        // after seconds.
        guard isAnswered(outcome) || outcome == .noAnswer, isQuick else { return .wrong("other-name-without-a-quick-answer") }
        return hasLeft ? .asExpected : .notShown("other-name-question-not-seen-outside-the-tunnel")
    }

    /// A new name that nobody has: the answer is that it does not exist. An
    /// address is one too, from a server that invents them. Only an API that
    /// tells an answer from a missing one will do.
    static func isAnswered(_ outcome: NetworkSpikeLookupOutcome) -> Bool {
        [.firstAnswer, .secondAnswer, .otherAnswer, .noSuchHost, .negativeAnswer].contains(outcome)
    }

    static func answering(_ round: SilentDNSRound) -> Verdict {
        switch round.answer {
        case .notAsked: .notShown("app-question-not-sent")
        case .silent: .wrong("app-question-not-answered")
        case .answered:
            !round.hasEcho ? .wrong("other-service-in-the-tunnel-not-reached") : round.step != .none ? .wrong("app-would-reconnect")
                : round.isDegraded ? .wrong("app-would-still-warn") : .asExpected
        }
    }

    /// A name of the VPN while its server is silent, asked through the API that
    /// tells a missing answer from "no such host". `getaddrinfo` has one error
    /// for both, so its result is only written down, unless it is an address.
    static func silentName(_ outcome: NetworkSpikeLookupOutcome, method: NetworkSpikeMethod) -> Verdict {
        switch outcome {
        case .firstAnswer, .secondAnswer, .otherAnswer: .wrong("name-got-an-address")
        case .temporaryFailure, .serverFailure, .deadline: .asExpected
        case .noSuchHost, .negativeAnswer: method == .getaddrinfo ? .asExpected : .wrong("name-got-no-such-host")
        case .noAnswer, .otherFailure: method == .getaddrinfo ? .asExpected : .notShown("name-result-not-readable")
        }
    }

    static func selfTest() throws {
        func round(_ answer: SilentDNSRound.Answer, degraded: Bool = false, step: SilentDNSRound.Step = .none, echo: Bool = true,
                   after: Int? = nil) -> SilentDNSRound {
            SilentDNSRound(answer: answer, isDegraded: degraded, step: step, hasEcho: echo, silentMilliseconds: after ?? (degraded ? grace : grace - 1))
        }
        guard SilentDNSWord.allCases.allSatisfy({ SilentDNSWord(Data($0.rawValue.utf8)) == $0 }), SilentDNSWord(Data("dns-silent ".utf8)) == nil,
              SilentDNSWord(Data()) == nil else { throw GuardFailure.executableUnsafe }
        let early = round(.silent), late = round(.silent, degraded: true)
        guard silence([early, late, late]) == .asExpected, showsGrace([early, late]), !showsGrace([early]), !showsGrace([late]),
              silence([early, round(.silent, after: grace)]) == .wrong("app-would-not-warn"),
              silence([round(.silent, degraded: true, after: grace - 1), late]) == .wrong("app-would-warn-too-early"),
              otherName(.noSuchHost, isQuick: true, hasLeft: true) == .asExpected,
              otherName(.noAnswer, isQuick: true, hasLeft: true) == .asExpected,
              otherName(.noAnswer, isQuick: false, hasLeft: true) == .wrong("other-name-without-a-quick-answer"),
              otherName(.noSuchHost, isQuick: true, hasLeft: false) == .notShown("other-name-question-not-seen-outside-the-tunnel"),
              otherName(.noSuchHost, isQuick: false, hasLeft: true) == .wrong("other-name-without-a-quick-answer"),
              otherName(.temporaryFailure, isQuick: true, hasLeft: false) == .wrong("other-name-without-a-quick-answer"),
              isAnswered(.noSuchHost), isAnswered(.negativeAnswer), isAnswered(.otherAnswer), !isAnswered(.temporaryFailure),
              !isAnswered(.serverFailure), !isAnswered(.noAnswer), !isAnswered(.otherFailure), !isAnswered(.deadline),
              silence([early, round(.answered)]) == .wrong("app-question-answered"),
              silence([early, round(.notAsked)]) == .notShown("app-question-not-sent"),
              silence([early, round(.silent, degraded: true, step: .reconnect)]) == .wrong("app-would-reconnect"),
              silence([early, round(.silent, degraded: true, echo: false)]) == .wrong("other-service-in-the-tunnel-not-reached"),
              answering(round(.answered)) == .asExpected, answering(round(.answered, degraded: true)) == .wrong("app-would-still-warn"),
              answering(round(.answered, step: .end)) == .wrong("app-would-reconnect"),
              answering(round(.answered, echo: false)) == .wrong("other-service-in-the-tunnel-not-reached"),
              answering(round(.silent)) == .wrong("app-question-not-answered"),
              answering(round(.notAsked)) == .notShown("app-question-not-sent"),
              silentName(.temporaryFailure, method: .multiResolver) == .asExpected,
              silentName(.noSuchHost, method: .multiResolver) == .wrong("name-got-no-such-host"),
              silentName(.negativeAnswer, method: .multiResolver) == .wrong("name-got-no-such-host"),
              silentName(.otherFailure, method: .multiResolver) == .notShown("name-result-not-readable"),
              silentName(.noSuchHost, method: .getaddrinfo) == .asExpected,
              silentName(.otherAnswer, method: .getaddrinfo) == .wrong("name-got-an-address") else { throw GuardFailure.executableUnsafe }
    }
}

/// `network-silent-dns` (PRD #4, acceptance example 6): one VPN with approved
/// names, whose DNS server answers, is silent, and answers again.
///
/// - Silent: the questions arrive at the stand-in gateway and get no answer, and
///   another service in the same tunnel works. The app's own judgement warns,
///   does not ask for a reconnect, and ends the warning with the first answer.
///   Its limits are seconds here, 90 and 180 in the app, and the
///   warning may come neither before its time nor after it.
/// - A name of the VPN then gets no address and no "no such host", and no
///   question for it leaves the Mac outside the tunnel. An encrypted question
///   would not be seen, and neither would one over TCP that is cut in two.
/// - A name that is not the VPN's still gets a quick answer, that it does not
///   exist, and its question is seen outside the tunnel and never in it. Which
///   server gave the answer is not shown. Without all this before the silence, as with encrypted questions, the case ends as inconclusive.
/// - In each phase the entry, the guard, the routes, the interface, the process
///   and the gateway's one connection are the same as before.
///
/// The app and `zeovpn` are not part of the lane: what they show for the warning
/// is for their own tests.
func rootRouteSliceSilentDNS(_ lane: RootRouteSliceMulti, baseline: RootPilotBaseline, invoking: InvokingIdentity, source: String,
                             cancellation: LaneCancellation) throws {
    let name = "network-silent-dns", participant = lane.participants[0]
    /// An unrelated name counts as answered within this time.
    let quick = 5.0
    func step(_ text: String) throws {
        guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
        report(name + "-step", "observed", text)
    }
    func measured(_ text: String) { report(name, "measured", text) }
    func require(_ verdict: SilentDNSJudge.Verdict, _ phase: String) throws {
        switch verdict {
        case .asExpected: break
        case .wrong(let reason):
            report(name + "-step", "fail", phase + "-" + reason)
            throw RouteSliceMultiFailure.caseFailed
        case .notShown(let reason):
            report(name + "-step", "inconclusive", phase + "-" + reason)
            throw RouteSliceCaseFailure.unavailable
        }
    }

    // Every name of the case is new, so a cache has none of them.
    func fresh() throws -> NetworkSpikeNonce { try NetworkSpikeNonce(hex: String(format: "%016llx", UInt64.random(in: .min ... .max))) }
    let owner = try fresh()
    /// What may not be seen outside the tunnel: the VPN's domain as a question
    /// holds it, and every name below it. And the controls, which must be.
    var inside: Set<String> = ["\u{1}a\u{7}fixture\u{4}test"], controls: Set<String> = []
    var outside: Set<String> = [], seenControls: Set<String> = []
    /// Names that are not the VPN's, seen in its tunnel.
    var strangers: Set<String> = []
    /// A capture that may have missed something proves nothing.
    func looking<Value>(_ body: () throws -> Value) throws -> Value {
        do { return try body() } catch RouteSliceMultiFailure.inconclusive { throw RouteSliceCaseFailure.unavailable }
    }
    let capture = try looking { try BoundCheckCapture(name: name) { _, place, _, bytes, _ in
        // One packet at a time, so a name cut in two over TCP is missed.
        let text = bytes.map { (65...90).contains($0) ? $0 + 32 : $0 }
        func holds(_ label: String) -> Bool { text.firstRange(of: Array(label.utf8)) != nil }
        guard place == .elsewhere else {
            strangers.formUnion(controls.filter(holds))
            return true
        }
        outside.formUnion(inside.filter(holds))
        seenControls.formUnion(controls.filter(holds))
        return true
    } }
    defer { capture.close() }
    let client = try BoundCheckLaneClient(resources: lane.resources, invoking: invoking, source: source)
    client.whileWaiting = { _ = try capture.watch(.zero) }
    func requireNothingOutside(_ phase: String) throws {
        _ = try capture.watch(.milliseconds(300))
        try requireNoLeakSeen(phase)
    }
    func requireNoLeakSeen(_ phase: String) throws {
        if !strangers.isEmpty { try require(.wrong("other-name-asked-in-the-tunnel"), phase) }
        if !outside.isEmpty { try require(.wrong("name-of-the-vpn-asked-outside-the-tunnel"), phase) }
    }
    func order(_ order: SilentDNSOrder) throws -> SilentDNSRound {
        guard let reply = try client.order(.silentDNS(order)).silentDNS else { throw LaneMessageError.malformedHeader }
        return reply
    }
    /// The capture must see such a question when one is sent outside.
    func requireControl(_ phase: String) throws {
        let label = try fresh().label
        controls.insert(label)
        _ = try order(.control(label: label))
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        repeat { _ = try capture.watch(.milliseconds(50)) } while !seenControls.contains(label) && ContinuousClock.now < deadline
        if !seenControls.contains(label) { try require(.notShown("capture-did-not-see-the-control"), phase) }
    }

    /// Asks for all names at once, as the desktop user and through the system.
    func lookUp(_ names: [(name: NetworkSpikeLookupName, method: NetworkSpikeMethod)], _ phase: String)
        throws -> [(label: String, outcome: NetworkSpikeLookupOutcome, seconds: Double)] {
        struct Asked { let label: String, session: RootNetworkSpikeLookupSession, method: NetworkSpikeMethod, name: NetworkSpikeLookupName }
        var asked: [Asked] = []
        defer { asked.forEach { $0.session.abandon() } }
        for wanted in names {
            let query = try fresh()
            if wanted.name == .fixture { inside.insert(query.label) } else { controls.insert(query.label) }
            let request = try NetworkSpikeLookupRequest(owner: owner, query: query, name: wanted.name, method: wanted.method)
            // The journey's clean-up confirms that it is gone, whatever happens here.
            let session = try RootNetworkSpikeLookupSession(request: request, identity: invoking) { try lane.resources.record($0, uid: nil) }
            asked.append(Asked(label: query.label, session: session, method: wanted.method, name: wanted.name))
        }
        let start = ContinuousClock.now
        // The system gives a question up after about half a minute.
        let deadline = start.advanced(by: .seconds(70))
        func passed() -> Double { Double(start.duration(to: .now).components.seconds) + Double(start.duration(to: .now).components.attoseconds) / 1e18 }
        var found: [(outcome: NetworkSpikeLookupOutcome, seconds: Double)?] = asked.map { _ in nil }
        while found.contains(where: { $0 == nil }), ContinuousClock.now < deadline {
            guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
            _ = try capture.watch(.zero)
            for index in asked.indices where found[index] == nil {
                guard let outcome = try asked[index].session.poll(milliseconds: 10) else { continue }
                let own = asked[index].session.childInterval.map { Double($0.end - $0.start) / 1_000_000 }
                found[index] = (outcome, own ?? passed())
            }
        }
        for one in asked { try one.session.stop() }
        return zip(asked, found).map { asked, found in
            let (outcome, seconds) = found ?? (.deadline, passed())
            measured("\(phase)-\(asked.name == .fixture ? "vpn" : "other")-name-\(asked.method.rawValue)-\(outcome.rawValue)-after-\(String(format: "%.1f", seconds))-s")
            return (asked.label, outcome, seconds)
        }
    }

    func tell(_ word: SilentDNSWord, _ phase: String) throws -> SilentDNSTold {
        guard let gateway = participant.gateway else { throw RouteSliceMultiFailure.setup }
        do {
            try LaneMessage(kind: .progress, body: Data(word.rawValue.utf8)).write(to: gateway.channel)
            let reply = try LaneMessage.read(from: gateway.channel, deadline: .now.advanced(by: .seconds(10)))
            guard reply.kind == .setup else { throw LaneMessageError.unknownKind }
            return try JSONDecoder().decode(SilentDNSTold.self, from: reply.body)
        } catch {
            // It serves one connection, and ends with it.
            report(name + "-step", "fail", phase + "-gateway-lost-its-connection")
            throw RouteSliceMultiFailure.caseFailed
        }
    }

    try step("control-before")
    try requireControl("before")

    try step("connect-and-approve")
    participant.adjustAgent = { $0.approveOnSignal = true }
    let interface = try lane.connect(0), tunnel = if_nametoindex(interface)
    try looking { try capture.add(tunnel: interface, number: 0) }
    guard tunnel != 0, let launch = participant.launch, let agent = participant.agent?.child,
          let process = POSIXEngineProcesses().inspect(launch.pid), process.realUID == launch.uid else { throw rootDNSFailure(.tunnelLost) }
    let proposal = try baseline.requireHeld(participant.recorder, interface: interface)
    try agent.requestApproval()
    func configured() throws -> RootDNSPublication {
        let found = try baseline.requireConfigured(participant.recorder, root: lane.root, interface: interface, pid: launch.pid, uid: launch.uid)
        guard found.tunnel == tunnel else { throw rootDNSFailure(.tunnelLost) }
        return found.publication
    }
    func tunnelRows() throws -> [String] {
        try RootRouteSliceEvidence.routes().filter { $0.interfaceIndex == tunnel && $0.prefix.length < 32 }.map(\.prefix.rawValue).sorted()
    }
    let publication = try configured(), rows = try tunnelRows()
    try baseline.requireStarted(participant.recorder, interface: interface, by: proposal)
    /// Nothing that belongs to the VPN has changed since it got its names.
    func requireUnchanged(_ phase: String) throws {
        let now = POSIXEngineProcesses().inspect(launch.pid)
        guard if_nametoindex(interface) == tunnel, now?.identity == process.identity else { throw rootDNSFailure(.tunnelLost) }
        guard try configured() == publication, try tunnelRows() == rows else { try require(.wrong("entry-guard-or-routes-changed"), phase); return }
        try requireNothingOutside(phase)
    }

    /// The server answers: names of the VPN get its address.
    func requireAnswers(_ phase: String) throws {
        // After a silence the system can need a moment for its first question.
        for attempt in 1...3 {
            let name = try lookUp([(.fixture, .getaddrinfo)], phase)[0]
            if name.outcome == .firstAnswer, try tell(.tell, phase).namesAnswered.contains(name.label) { break }
            if attempt == 3 { try require(.wrong("name-of-the-vpn-not-answered"), phase) }
            Thread.sleep(forTimeInterval: 1)
        }
        try require(SilentDNSJudge.answering(order(.round)), phase)
        try requireUnchanged(phase)
    }
    /// One more try: a slow network is no fault of the VPN.
    func otherName(_ phase: String) throws -> SilentDNSJudge.Verdict {
        var verdict = SilentDNSJudge.Verdict.asExpected
        for _ in 1...2 {
            let other = try lookUp([(.unmatched, .multiResolver)], phase)[0]
            _ = try capture.watch(.milliseconds(300))
            // The system can say "no such host" without asking anybody.
            let hasLeft = seenControls.contains(other.label)
            measured("\(phase)-other-name-question-\(hasLeft ? "seen" : "not-seen")-outside-the-tunnel")
            verdict = SilentDNSJudge.otherName(other.outcome, isQuick: other.seconds < quick, hasLeft: hasLeft)
            if verdict == .asExpected { break }
        }
        return verdict
    }

    _ = try order(.begin(interface: interface))
    try step("server-answers")
    try requireAnswers("answers")
    let isOtherShown = try otherName("answers") == .asExpected
    if !isOtherShown { measured("other-name-not-shown-no-quick-answer-before-the-silence") }

    try step("server-silent")
    // The time of the silence counts from this answer.
    try require(SilentDNSJudge.answering(order(.round)), "silent")
    let before = try tell(.silent, "silent")
    guard before.isSilent, before.namesUnanswered.isEmpty, before.presenceUnanswered == 0, before.presenceAnswered > 0 else {
        try require(.notShown("gateway-not-silent-or-silent-too-early"), "silent"); return
    }
    // Five seconds each: the first ends before the app may warn, the last after both limits.
    var rounds: [SilentDNSRound] = []
    for number in 1...4 {
        rounds.append(try order(.round))
        measured("silent-round-\(number)-after-\(rounds[number - 1].silentMilliseconds)-ms-\(rounds[number - 1].isDegraded ? "warning" : "no-warning")")
    }
    try require(SilentDNSJudge.silence(rounds), "silent")
    if !SilentDNSJudge.showsGrace(rounds) { try require(.notShown("rounds-too-slow-for-the-time-before-the-warning"), "silent") }
    try requireUnchanged("silent")

    try step("names-while-silent")
    if isOtherShown { try require(otherName("silent"), "silent") }
    let silent = try lookUp([(.fixture, .multiResolver), (.fixture, .getaddrinfo)], "silent")
    let told = try tell(.tell, "silent")
    // First that the questions came to the server: otherwise nothing was silent.
    guard silent.allSatisfy({ told.namesUnanswered.contains($0.label) }), told.presenceUnanswered >= rounds.count,
          told.presenceAnswered == before.presenceAnswered, told.namesAnswered == before.namesAnswered else {
        try require(.notShown("questions-did-not-reach-the-server"), "silent"); return
    }
    try require(SilentDNSJudge.silentName(silent[0].outcome, method: .multiResolver), "silent")
    try require(SilentDNSJudge.silentName(silent[1].outcome, method: .getaddrinfo), "silent")
    try require(SilentDNSJudge.silence([order(.round)]), "silent-at-the-end")
    try requireUnchanged("silent")

    try step("server-answers-again")
    guard try !tell(.answers, "again").isSilent else { try require(.notShown("gateway-still-silent"), "again"); return }
    try requireAnswers("again")

    try step("disconnect")
    try requireControl("after")
    try requireNoLeakSeen("after")
    try looking { try capture.requireComplete() }
    // That was the last read, and it may have brought something.
    try requireNoLeakSeen("after")
    try client.stop()
    try lane.disconnect(0)
    try lane.requireAllGone()
    try baseline.requireRestored(lane.root, .residue)
    // Last, so that everything else has been looked at.
    if !isOtherShown { try require(.notShown("other-name-had-no-quick-answer-before-the-silence"), "answers") }
}
#endif
