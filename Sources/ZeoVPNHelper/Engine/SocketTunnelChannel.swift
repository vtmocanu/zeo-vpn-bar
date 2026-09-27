import Darwin
import EngineRunnerProtocol
import Foundation
import VPNCore

/// Socket pairs for tunnel runners.
struct SocketTunnelChannels: TunnelChannelFactory {
    var now: @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now }

    func makeChannel() throws -> (channel: any TunnelChannel, runnerDescriptor: Int32) {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
            throw RunnerProtocolError.ioFailure(errno: errno)
        }
        var enabled: Int32 = 1
        for descriptor in pair {
            // The launch shim's move clears close-on-exec on the runner's
            // copy only.
            _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
            _ = setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        }
        return (SocketTunnelChannel(descriptor: pair[0], now: now), pair[1])
    }
}

/// The helper's end of one runner's socket. Every frame goes through
/// `RunnerFrameIO` and `RunnerFrameCodec`; the receiving budget lives as long
/// as the stream, so a flood trips it however the reads are spread.
final class SocketTunnelChannel: TunnelChannel, @unchecked Sendable {
    private let descriptor: Int32
    private let writeLock = NSLock()
    private let stateLock = NSLock()
    private var budget: RunnerStreamBudget
    private var closed = false

    init(descriptor: Int32, now: @escaping @Sendable () -> ContinuousClock.Instant) {
        self.descriptor = descriptor
        budget = RunnerStreamBudget(now: now)
    }

    deinit {
        Darwin.close(descriptor)
    }

    func send(_ command: consuming TunnelRunnerCommand) throws {
        let body = try RunnerFrameCodec.encode(command)
        try writeLock.withLock {
            guard !stateLock.withLock({ closed }) else { throw RunnerProtocolError.endOfStream }
            try RunnerFrameIO.writeFrame(body, to: descriptor, stream: .helperToTunnel)
        }
    }

    /// One reader only: the engine's thread.
    func nextEvent() throws -> TunnelRunnerEvent {
        var current = stateLock.withLock { budget }
        defer { stateLock.withLock { budget = current } }
        let frame = try RunnerFrameIO.readFrame(from: descriptor, stream: .tunnelToHelper, budget: &current)
        return try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) }
    }

    /// Shuts the socket down so a blocked read returns; the descriptor is
    /// closed when the channel is released, never while a read may use it.
    func close() {
        stateLock.withLock {
            guard !closed else { return }
            closed = true
            _ = shutdown(descriptor, SHUT_RDWR)
        }
    }
}
