import Darwin
import EngineRunnerProtocol
import Foundation
@testable import OpenConnectRunnerCore
import Testing
import VPNCore

private let exitTestsHaveTSan = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "__tsan_init") != nil

private final class ExitPathFixture: @unchecked Sendable {
    private(set) var peer: Int32
    let runner: Int32
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var status: Int32?
    init() throws {
        var pair: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        peer = pair[0]; runner = pair[1]
    }
    func start(auth: Bool) {
        Thread {
            let code = OpenConnectRunnerMain.run(
                arguments: ["Fixture", auth ? "auth" : "tunnel"],
                socketDescriptor: self.runner, tunnelDescriptor: -1, identityDescriptor: -1
            )
            self.lock.lock(); self.status = code; self.lock.unlock()
            _ = shutdown(self.runner, SHUT_WR)
            self.done.signal()
        }.start()
    }
    func finish(expected: Int32) throws {
        try #require(done.wait(timeout: .now() + 10) == .success)
        lock.lock(); let status = status; lock.unlock()
        #expect(status == expected)
        #expect(status.map { !(200...211).contains($0) } == true)
    }
    func closePeerBeforeStart() {
        close(peer)
        peer = -1
    }
    deinit { if peer >= 0 { close(peer) }; close(runner) }
}

@Test(arguments: [[], ["Fixture"], ["Fixture", "unknown"], ["Fixture", "auth", "extra"]])
func everyArgumentRejectionUsesUnreservedUsageStatus(arguments: [String]) {
    let status = OpenConnectRunnerMain.run(arguments: arguments, socketDescriptor: -1)
    #expect(status == 64)
    #expect(!(200...211).contains(status))
}

@Test(.disabled(if: exitTestsHaveTSan, "exit-test children abort under ThreadSanitizer"))
func theActualProcessEntryUsesUnreservedUsageStatus() async {
    await #expect(processExitsWith: .exitCode(64)) { OpenConnectRunnerMain.run() }
}

@Test(arguments: [false, true]) func invalidInheritedSocketUsesUnreservedProtocolStatus(auth: Bool) {
    let status = OpenConnectRunnerMain.run(arguments: ["Fixture", auth ? "auth" : "tunnel"], socketDescriptor: -1)
    #expect(status == 70)
    #expect(!(200...211).contains(status))
}

@Test(arguments: [false, true]) func initialStopOrCancelUsesUnreservedSuccessStatus(auth: Bool) throws {
    let fixture = try ExitPathFixture()
    let stream: RunnerStream = auth ? .appToAuth : .helperToTunnel
    let frame: SecretBytes
    if auth { frame = try RunnerFrameCodec.encode(AuthRunnerRequest.cancel) }
    else { frame = try RunnerFrameCodec.encode(TunnelRunnerCommand.stop) }
    try RunnerFrameIO.writeFrame(frame, to: fixture.peer, stream: stream)
    fixture.start(auth: auth)
    try fixture.finish(expected: 0)
}

@Test(arguments: [false, true]) func initialEOFUsesUnreservedProtocolStatus(auth: Bool) throws {
    let fixture = try ExitPathFixture()
    #expect(shutdown(fixture.peer, SHUT_WR) == 0)
    fixture.start(auth: auth)
    try fixture.finish(expected: 70)
}

@Test(arguments: [false, true]) func aZeroLengthPrefixUsesUnreservedProtocolStatus(auth: Bool) throws {
    let fixture = try ExitPathFixture()
    var prefix: UInt32 = 0
    try #require(withUnsafeBytes(of: &prefix) { write(fixture.peer, $0.baseAddress, $0.count) } == 4)
    fixture.start(auth: auth)
    try fixture.finish(expected: 70)
}

@Test(arguments: [false, true]) func anUndecodableInitialBodyUsesUnreservedProtocolStatus(auth: Bool) throws {
    let fixture = try ExitPathFixture()
    var builder = try SecretBytesBuilder(capacity: 2)
    try builder.append(UInt8(ascii: "{")); try builder.append(UInt8(ascii: "}"))
    let frame = builder.finish()
    try RunnerFrameIO.writeFrame(frame, to: fixture.peer, stream: auth ? .appToAuth : .helperToTunnel)
    fixture.start(auth: auth)
    try fixture.finish(expected: 70)
}

@Test(arguments: [false, true]) func wrongInitialCommandTypeUsesUnreservedProtocolStatus(auth: Bool) throws {
    let fixture = try ExitPathFixture()
    let frame: SecretBytes
    if auth { frame = try RunnerFrameCodec.encode(TunnelRunnerCommand.stop) }
    else { frame = try RunnerFrameCodec.encode(AuthRunnerRequest.cancel) }
    try RunnerFrameIO.writeFrame(frame, to: fixture.peer, stream: auth ? .appToAuth : .helperToTunnel)
    fixture.start(auth: auth)
    try fixture.finish(expected: 70)
}

@Test func aFormResponseBeforeAuthStartUsesUnreservedProtocolStatus() throws {
    let fixture = try ExitPathFixture()
    let response = ChallengeResponse(promptID: ChallengePromptID(rawValue: 1)!)
    let frame = try RunnerFrameCodec.encode(AuthRunnerRequest.formResponse(response))
    try RunnerFrameIO.writeFrame(frame, to: fixture.peer, stream: .appToAuth)
    fixture.start(auth: true)
    try fixture.finish(expected: 70)
}

@Test(arguments: [false, true]) func terminalWriteFailureUsesUnreservedProtocolStatus(auth: Bool) throws {
    let fixture = try ExitPathFixture()
    let frame: SecretBytes
    if auth { frame = try RunnerFrameCodec.encode(AuthRunnerRequest.cancel) }
    else { frame = try RunnerFrameCodec.encode(TunnelRunnerCommand.stop) }
    try RunnerFrameIO.writeFrame(frame, to: fixture.peer, stream: auth ? .appToAuth : .helperToTunnel)
    fixture.closePeerBeforeStart()
    fixture.start(auth: auth)
    try fixture.finish(expected: 70)
}
