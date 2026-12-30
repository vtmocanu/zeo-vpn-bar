import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedLaneProtocol
import Testing

private func lanePair() throws -> [Int32] {
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
    return pair
}

@Test("deadline-bounded end check accepts a terminal frame from a peer that already exited")
func laneEndAfterPeerExit() throws {
    let pair = try lanePair()
    defer { Darwin.close(pair[1]) }
    do {
        defer { Darwin.close(pair[0]) }
        try LaneMessage(kind: .setup, body: Data("finished".utf8)).write(to: pair[0])
        #expect(shutdown(pair[0], SHUT_WR) == 0)
    }
    // Precondition, a macOS fact behind the 2026-10-22 detach shutdown
    // failure: the exited peer leaves a socket that rejects socket options.
    #expect(throws: LaneMessageError.ioFailure) { try LaneMessage.configureSocket(pair[1], timeoutSeconds: 1) }
    _ = try LaneMessage.read(from: pair[1], deadline: .now.advanced(by: .seconds(1)))
    try LaneMessage.requireEnd(from: pair[1], deadline: .now.advanced(by: .seconds(1)))
}

@Test("deadline-bounded end check waits for an EOF that arrives after an empty poll slice")
func laneEndAfterDelayedExit() throws {
    let pair = try lanePair()
    defer { Darwin.close(pair[1]) }
    let peer = pair[0]
    // Poll slices last up to one second; close after the first one expires.
    // A dedicated thread and a wide deadline tolerate full-suite CPU load.
    Thread.detachNewThread {
        Thread.sleep(forTimeInterval: 1.1)
        _ = shutdown(peer, SHUT_WR); Darwin.close(peer)
    }
    try LaneMessage.requireEnd(from: pair[1], deadline: .now.advanced(by: .seconds(10)))
}

@Test("deadline-bounded end check rejects trailing bytes and a silent peer", .timeLimit(.minutes(1)))
func laneEndRejectsTrailingAndSilentPeers() throws {
    let trailing = try lanePair()
    defer { trailing.forEach { Darwin.close($0) } }
    #expect(Darwin.write(trailing[0], [UInt8(0)], 1) == 1)
    #expect(throws: LaneMessageError.trailingBytes) {
        try LaneMessage.requireEnd(from: trailing[1], deadline: .now.advanced(by: .seconds(1)))
    }
    let silent = try lanePair()
    defer { silent.forEach { Darwin.close($0) } }
    let start = ContinuousClock.now
    #expect(throws: LaneMessageError.ioFailure) {
        try LaneMessage.requireEnd(from: silent[1], deadline: start.advanced(by: .milliseconds(50)))
    }
    #expect(start.duration(to: .now) < .seconds(5))
}

@Test("test-lane helper framing cap equals the production wire cap")
func laneHelperFramingCapMatchesProduction() {
    #expect(LaneFramingContract.maximumHelperFrameBytes == PrivilegedIPCWireContract.maximumFrameBytes)
    #expect(LaneMessageKind.helperRequest.maximumBytes == PrivilegedIPCWireContract.maximumFrameBytes)
    #expect(LaneMessageKind.helperReply.maximumBytes == PrivilegedIPCWireContract.maximumFrameBytes)
}
