#if DEBUG
import EngineRunnerProtocol
import Foundation
@testable import ZeoVPNHelperCore

/// Observe successful start handoff without retaining or altering secrets.
final class RootRuntimeChannels: TunnelChannelFactory, @unchecked Sendable {
    private let lock = NSLock()
    private var starts = 0
    var startCount: Int { lock.withLock { starts } }
    func makeChannel() throws -> (channel: any TunnelChannel, runnerDescriptor: Int32) {
        let pair = try SocketTunnelChannels().makeChannel()
        return (ObservedChannel(wrapped: pair.channel, recordStart: { [self] in lock.withLock { starts += 1 } }), pair.runnerDescriptor)
    }
    private final class ObservedChannel: TunnelChannel, @unchecked Sendable {
        let wrapped: any TunnelChannel
        let recordStart: @Sendable () -> Void
        init(wrapped: any TunnelChannel, recordStart: @escaping @Sendable () -> Void) {
            self.wrapped = wrapped; self.recordStart = recordStart
        }
        func send(_ command: consuming TunnelRunnerCommand) throws {
            switch consume command {
            case .tunnelStart(let start):
                try wrapped.send(.tunnelStart(start))
                recordStart()
            case .openVPNStart(let start): try wrapped.send(.openVPNStart(start))
            case .stop: try wrapped.send(.stop)
            case .reconnect(let deadline): try wrapped.send(.reconnect(deadline: deadline))
            }
        }
        func nextEvent() throws -> TunnelRunnerEvent { try wrapped.nextEvent() }
        func close() { wrapped.close() }
    }
}
#endif
