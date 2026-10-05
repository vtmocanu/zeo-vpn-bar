#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol

enum AgentReadinessFailure: String, Error { case missingReady, malformedReady, readyIO }

/// Exact fixed readiness frame, checked byte by byte before any arbitrary
/// peer body is allocated. The deadline applies to the whole frame, including
/// a peer that supplies one byte just before each socket timeout.
func waitForAgentReady(descriptor: Int32, lifetime: Duration) throws {
    try waitForFixedProgress(descriptor: descriptor, code: "ready", lifetime: lifetime)
}

func waitForFixedProgress(descriptor: Int32, code: String, lifetime: Duration) throws {
    let expected = try LaneMessage(kind: .progress, body: Data(code.utf8)).encoded()
    let deadline = ContinuousClock.now.advanced(by: lifetime)
    var offset = 0
    var socket = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
    while offset < expected.count {
        let remaining = ContinuousClock.now.duration(to: deadline).components
        guard remaining.seconds > 0 || remaining.attoseconds > 0 else { throw AgentReadinessFailure.missingReady }
        let milliseconds = min(1_000, max(1, Int(remaining.seconds) * 1_000 + Int(remaining.attoseconds / 1_000_000_000_000_000)))
        let ready = Darwin.poll(&socket, 1, Int32(milliseconds))
        if ready < 0 && errno == EINTR { continue }
        guard ready >= 0 else { throw AgentReadinessFailure.readyIO }
        if ready == 0 { continue }
        var byte: UInt8 = 0
        var count: Int
        repeat { count = recv(descriptor, &byte, 1, MSG_DONTWAIT) } while count < 0 && errno == EINTR
        if count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) { continue }
        if count == 0 { throw AgentReadinessFailure.missingReady }
        guard count == 1 else { throw AgentReadinessFailure.readyIO }
        guard byte == expected[offset] else { throw AgentReadinessFailure.malformedReady }
        offset += 1
    }
}

func readinessControls() throws {
    let valid = try LaneMessage(kind: .progress, body: Data("ready".utf8)).encoded()
    let cases: [(Data, Bool, AgentReadinessFailure?)] = [
        (valid, false, nil), (Data(), true, .missingReady), (Data(), false, .missingReady),
        (Data(valid.prefix(3)), false, .missingReady),
        (Data([1, 255]), false, .malformedReady),
        (Data([1, 4, 255]), false, .malformedReady),
        (try LaneMessage(kind: .progress, body: Data("other".utf8)).encoded(), false, .malformedReady),
    ]
    for (bytes, halfClose, expected) in cases {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try pair.forEach { try LaneMessage.configureSocket($0) }
        if !bytes.isEmpty {
            guard bytes.withUnsafeBytes({ Darwin.write(pair[0], $0.baseAddress, $0.count) }) == bytes.count else { throw LaneMessageError.ioFailure }
        }
        if halfClose { guard shutdown(pair[0], SHUT_WR) == 0 else { throw LaneMessageError.ioFailure } }
        let start = ContinuousClock.now
        do {
            try waitForAgentReady(descriptor: pair[1], lifetime: .milliseconds(30))
            guard expected == nil else { throw LaneChildError.waitFailed }
        } catch let error as AgentReadinessFailure {
            guard error == expected else { throw error }
        }
        guard start.duration(to: .now) < .seconds(5) else { throw LaneMessageError.ioFailure }
    }
}
#endif
