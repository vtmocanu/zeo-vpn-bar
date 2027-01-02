import Darwin
import Dispatch
import EngineRunnerProtocol
import Foundation
@testable import OpenConnectRunnerCore
import Testing

/// When each step of the control happened, as its own thread said.
private final class TraceTimes: @unchecked Sendable {
    private let lock = NSLock()
    private var times: [String: ContinuousClock.Instant] = [:]
    func record(_ label: String) { lock.withLock { times[label] = .now } }
    subscript(_ label: String) -> ContinuousClock.Instant? { lock.withLock { times[label] } }
}

/// Whether a stop forces the end at once or leaves the library time to tell
/// the gateway. The gateway tests show that the goodbye arrives.
private final class GoodbyeFixture {
    let helper: Int32
    let runner: Int32
    let control: AuthControl
    let times = TraceTimes()
    private let commandReader: Int32
    private let commandWriter: Int32
    private var others: [Int32] = []

    init(limit: DispatchTimeInterval, newConnectionIsRepair: Bool = true) throws {
        let channel = try Self.pair()
        helper = channel.0; runner = channel.1
        var pipes: [Int32] = [-1, -1]
        try #require(pipe(&pipes) == 0)
        for end in pipes { try #require(fcntl(end, F_SETFL, O_NONBLOCK) == 0) }
        commandReader = pipes[0]; commandWriter = pipes[1]
        control = try AuthControl(
            descriptor: runner, goodbyeLimit: limit, newConnectionIsRepair: newConnectionIsRepair,
            trace: { [times] in times.record($0) }
        )
        control.attachCommandPipe(commandWriter)
        control.start(budget: RunnerStreamBudget())
    }

    private static func pair() throws -> (Int32, Int32) {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
        return (ends[0], ends[1])
    }

    /// A new connection of the library; returns the gateway's end of it.
    func connect() throws -> Int32 {
        let ends = try Self.pair()
        others += [ends.0, ends.1]
        control.captureInterruptSocket(ends.1, setConnectTimeout: { _, _ in 0 })
        return ends.0
    }

    /// Returns when the control has taken it.
    func stop() throws {
        let frame = try RunnerFrameCodec.encode(TunnelRunnerCommand.stop)
        try RunnerFrameIO.writeFrame(frame, to: helper, stream: .helperToTunnel)
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while !control.isCancelled && ContinuousClock.now < deadline { usleep(1_000) }
        try #require(control.isCancelled)
    }

    /// The commands that the library has not read yet.
    func commands() -> Int {
        var buffer = [UInt8](repeating: 0, count: 16)
        return max(0, read(commandReader, &buffer, buffer.count))
    }

    /// Whether the connection was shut, asked for at most this long.
    func isShut(_ gateway: Int32, within milliseconds: Int32) -> Bool {
        var ready = pollfd(fd: gateway, events: Int16(POLLIN), revents: 0)
        guard poll(&ready, 1, milliseconds) == 1 else { return false }
        var byte: UInt8 = 0
        return recv(gateway, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 0
    }

    deinit {
        control.finish()
        ([helper, runner, commandReader, commandWriter] + others).forEach { close($0) }
    }
}

@Test func aStopLeavesAStandingConnectionOpen() throws {
    let fixture = try GoodbyeFixture(limit: .seconds(600))
    let gateway = try fixture.connect()
    fixture.control.setStanding(true)
    try fixture.stop()
    #expect(fixture.control.hasBegunGoodbye)
    #expect(!fixture.control.protocolViolated)
    #expect(fixture.commands() == 1)
    #expect(!fixture.isShut(gateway, within: 200))
}

@Test func aGoodbyeThatTakesTooLongIsForced() throws {
    let fixture = try GoodbyeFixture(limit: .milliseconds(200))
    let gateway = try fixture.connect()
    fixture.control.setStanding(true)
    try fixture.stop()
    #expect(fixture.isShut(gateway, within: 10_000))
    #expect(fixture.control.hasBegunGoodbye)
}

/// Nobody reads the channel after the stop: its end neither forces anything
/// nor keeps the limit from coming.
@Test(arguments: [false, true]) func aHelperThatEndsAfterTheStopChangesNothingOfTheLimit(isShort: Bool) throws {
    // Long enough that the helper has ended before the short one comes.
    let fixture = try GoodbyeFixture(limit: isShort ? .seconds(3) : .seconds(600))
    let gateway = try fixture.connect()
    fixture.control.setStanding(true)
    try fixture.stop()
    #expect(shutdown(fixture.helper, SHUT_RDWR) == 0)
    #expect(fixture.control.hasBegunGoodbye)
    #expect(!fixture.isShut(gateway, within: 200))
    if isShort {
        #expect(fixture.isShut(gateway, within: 10_000))
        let begun = try #require(fixture.times["goodbye.begin"])
        // Traced after the shutdown that the gateway has just seen.
        let traced = ContinuousClock.now.advanced(by: .seconds(10))
        while fixture.times["watcher.socketShutdown=0"] == nil && ContinuousClock.now < traced { usleep(1_000) }
        let forced = try #require(fixture.times["watcher.socketShutdown=0"])
        #expect(begun.duration(to: forced) >= .seconds(3))
    }
}

@Test func aStopWithoutAStandingConnectionIsForcedAtOnce() throws {
    let fixture = try GoodbyeFixture(limit: .seconds(600))
    let gateway = try fixture.connect()
    try fixture.stop()
    #expect(!fixture.control.hasBegunGoodbye)
    #expect(fixture.isShut(gateway, within: 10_000))
}

@Test func aStopAfterAWrittenPauseIsForcedAtOnce() throws {
    let fixture = try GoodbyeFixture(limit: .seconds(600))
    let gateway = try fixture.connect()
    fixture.control.setStanding(true)
    fixture.control.pause { true }
    try fixture.stop()
    #expect(!fixture.control.hasBegunGoodbye)
    #expect(fixture.isShut(gateway, within: 10_000))
}

/// The pause has been taken, and the reconnect that follows has not begun.
@Test func aStopAfterATakenPauseIsForcedAtOnce() throws {
    let fixture = try GoodbyeFixture(limit: .seconds(600))
    let gateway = try fixture.connect()
    fixture.control.setStanding(true)
    fixture.control.pause { true }
    #expect(fixture.control.takePause() != nil)
    try fixture.stop()
    #expect(!fixture.control.hasBegunGoodbye)
    #expect(fixture.isShut(gateway, within: 10_000))
}

/// Looking for a pause that nobody asked for changes nothing.
@Test func aStopWithoutAPauseStillSaysGoodbye() throws {
    let fixture = try GoodbyeFixture(limit: .seconds(600))
    _ = try fixture.connect()
    fixture.control.setStanding(true)
    #expect(fixture.control.takePause() == nil)
    try fixture.stop()
    #expect(fixture.control.hasBegunGoodbye)
}

/// GlobalProtect signs out on a new connection; AnyConnect opens one only to
/// repair the session.
@Test(arguments: [false, true]) func aNewConnectionDuringTheGoodbye(isRepair: Bool) throws {
    let fixture = try GoodbyeFixture(limit: .seconds(600), newConnectionIsRepair: isRepair)
    _ = try fixture.connect()
    fixture.control.setStanding(true)
    try fixture.stop()
    #expect(fixture.commands() == 1)
    let next = try fixture.connect()
    #expect(fixture.isShut(next, within: isRepair ? 10_000 : 200) == isRepair)
    #expect(fixture.commands() == (isRepair ? 1 : 0))
}

@Test func aNewConnectionOfAnyConnectEndsTheStandingOne() throws {
    let fixture = try GoodbyeFixture(limit: .seconds(600))
    _ = try fixture.connect()
    fixture.control.setStanding(true)
    let next = try fixture.connect()
    try fixture.stop()
    #expect(!fixture.control.hasBegunGoodbye)
    #expect(fixture.isShut(next, within: 10_000))
}

/// The stop comes before or after the message; no order leaves it time.
@Test(arguments: [false, true]) func aRepairAndAStopInEitherOrderForceTheEnd(stopFirst: Bool) throws {
    let fixture = try GoodbyeFixture(limit: .seconds(600), newConnectionIsRepair: false)
    let gateway = try fixture.connect()
    fixture.control.setStanding(true)
    if stopFirst { try fixture.stop() }
    fixture.control.repairBegins()
    if !stopFirst { try fixture.stop() }
    #expect(fixture.control.hasBegunGoodbye == stopFirst)
    #expect(fixture.isShut(gateway, within: 10_000))
    let next = try fixture.connect()
    #expect(fixture.isShut(next, within: 10_000))
}

@Test func aRepairAndAStopAtTheSameTimeForceTheEnd() throws {
    for _ in 0..<200 {
        let fixture = try GoodbyeFixture(limit: .seconds(600), newConnectionIsRepair: false)
        let gateway = try fixture.connect()
        fixture.control.setStanding(true)
        let control = fixture.control
        let done = DispatchSemaphore(value: 0)
        Thread { control.repairBegins(); done.signal() }.start()
        try fixture.stop()
        try #require(done.wait(timeout: .now() + 10) == .success)
        #expect(fixture.isShut(gateway, within: 10_000))
    }
}

/// AnyConnect's UDP session can break while its connection stands.
@Test func aBrokenSessionOfAnyConnectLeavesTheConnectionStanding() throws {
    let fixture = try GoodbyeFixture(limit: .seconds(600))
    let gateway = try fixture.connect()
    fixture.control.setStanding(true)
    fixture.control.repairBegins()
    try fixture.stop()
    #expect(fixture.control.hasBegunGoodbye)
    #expect(!fixture.isShut(gateway, within: 200))
}

/// The library may have freed its pipe by then, and the number may belong to
/// something else.
@Test func aLimitThatEndsAfterTheSessionTouchesNothing() throws {
    let fixture = try GoodbyeFixture(limit: .milliseconds(300))
    let gateway = try fixture.connect()
    fixture.control.setStanding(true)
    try fixture.stop()
    fixture.control.detachCommandPipe()
    #expect(fixture.commands() == 1)
    #expect(!fixture.isShut(gateway, within: 1_500))
    #expect(fixture.commands() == 0)
}
