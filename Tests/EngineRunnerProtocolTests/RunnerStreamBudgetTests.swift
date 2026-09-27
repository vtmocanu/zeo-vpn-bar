import Darwin
import EngineRunnerProtocol
import Foundation
import Testing
import VPNCore

// The stream budget as frame I/O charges it: one budget per stream for the
// stream's lifetime (M1 brief A4 item 4, as corrected by Phase 1 A1).

private final class FrozenClock: @unchecked Sendable {
    private let lock = NSLock()
    private var instant = ContinuousClock.now

    var now: ContinuousClock.Instant { lock.withLock { instant } }

    func advance(_ duration: Duration) {
        lock.withLock { instant = instant.advanced(by: duration) }
    }
}

/// A socket pair holding `count` queued `{}` frames on the read side.
private func queuedFrames(_ count: Int) throws -> (reader: Int32, writer: Int32) {
    var descriptors: [Int32] = [0, 0]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else { throw POSIXError(.EIO) }
    var size: Int32 = 1 << 20
    setsockopt(descriptors[0], SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(descriptors[1], SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size))
    let frame: [UInt8] = [0, 0, 0, 2, 0x7B, 0x7D]
    for _ in 0..<count {
        let written = frame.withUnsafeBytes { Darwin.write(descriptors[1], $0.baseAddress!, $0.count) }
        guard written == frame.count else { throw POSIXError(.EIO) }
    }
    return (descriptors[0], descriptors[1])
}

@Suite("Runner protocol: stream budget over frame I/O")
struct RunnerStreamBudgetTests {
    @Test
    func sixtyFiveFramesWithNoClockAdvanceTripTheBudget() throws {
        let clock = FrozenClock()
        let (reader, writer) = try queuedFrames(65)
        defer { close(reader); close(writer) }
        var budget = RunnerStreamBudget(now: { clock.now })
        for _ in 0..<64 {
            _ = try RunnerFrameIO.readFrame(from: reader, stream: .tunnelToHelper, budget: &budget)
        }
        #expect(throws: RunnerProtocolError.limitExceeded) {
            _ = try RunnerFrameIO.readFrame(from: reader, stream: .tunnelToHelper, budget: &budget)
        }
    }

    @Test
    func theSustainedRateNeverTrips() throws {
        let clock = FrozenClock()
        let frames = 32 * 10
        let (reader, writer) = try queuedFrames(frames)
        defer { close(reader); close(writer) }
        var budget = RunnerStreamBudget(now: { clock.now })
        for _ in 0..<frames {
            clock.advance(.milliseconds(1_000 / 32))
            _ = try RunnerFrameIO.readFrame(from: reader, stream: .tunnelToHelper, budget: &budget)
        }
    }

    /// Why the budget must live as long as the stream: one made per read
    /// always starts full, so a flood never trips it.
    @Test
    func aBudgetPerReadNeverTrips() throws {
        let clock = FrozenClock()
        let (reader, writer) = try queuedFrames(200)
        defer { close(reader); close(writer) }
        for _ in 0..<200 {
            var fresh = RunnerStreamBudget(now: { clock.now })
            _ = try RunnerFrameIO.readFrame(from: reader, stream: .tunnelToHelper, budget: &fresh)
        }
    }
}
