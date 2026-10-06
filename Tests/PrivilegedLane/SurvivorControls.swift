#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol

func survivorControls() throws {
    let stop = try LaneMessage(kind: .stop).encoded()
    let cases: [(Data, Bool, LaneMessageError?)] = [
        (Data(), true, nil), (stop, true, nil),
        (Data([1, 5, 0]), true, .truncated),
        (stop + Data([0]), true, .trailingBytes),
        (Data([1, 5, 0, 0, 0, 1]), true, .oversized),
        (Data([1, 255, 0, 0, 0, 0]), true, .unknownKind),
        (Data([0, 5, 0, 0, 0, 0]), true, .malformedHeader),
        (stop, false, .ioFailure), (Data(), false, nil),
    ]
    for (bytes, halfClose, expected) in cases {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try pair.forEach { try LaneMessage.configureSocket($0) }
        if !bytes.isEmpty {
            guard bytes.withUnsafeBytes({ Darwin.write(pair[0], $0.baseAddress, $0.count) }) == bytes.count else {
                throw LaneMessageError.ioFailure
            }
        }
        if halfClose { guard shutdown(pair[0], SHUT_WR) == 0 else { throw LaneMessageError.ioFailure } }
        let before = ContinuousClock.now
        do {
            try waitForSurvivorControl(descriptor: pair[1], lifetime: .milliseconds(30))
            guard expected == nil else { throw LaneChildError.waitFailed }
        } catch let error as LaneMessageError {
            guard error == expected else { throw error }
        }
        guard before.duration(to: .now) < .seconds(5) else { throw LaneMessageError.ioFailure }
    }
    let example = IsolationObservation(uid: 34_127, effectiveUID: 34_127, gid: 34_127, effectiveGID: 34_127,
        group: 34_127, groupCount: 1, processLimit: 1, coreLimit: 0, fileSizeLimit: 0,
        regainRootErrno: EPERM, forkErrno: EAGAIN, siblingSignalErrno: EPERM)
    let bytes = try JSONEncoder().encode(example)
    let message = try LaneMessage(kind: .progress, body: bytes)
    let decoded = try JSONDecoder().decode(IsolationObservation.self, from: message.body)
    guard decoded.uid == example.uid, decoded.fileSizeLimit == 0, decoded.coreLimit == 0 else { throw LaneMessageError.ioFailure }
}
#endif
