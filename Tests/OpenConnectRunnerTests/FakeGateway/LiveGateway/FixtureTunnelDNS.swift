import Foundation

/// Measurement 18: the lane's synthetic gateway answering the scoped DNS it
/// pushed, from inside the tunnel. One owner reads CSTP frames through
/// `receive`, answers DPD, and passes data frames to the slot responder,
/// whose receipt follows only a fully sent reply. A case with pages gives them
/// too: they see every data frame first. Pure: the caller supplies the clock,
/// the stoppable receive and the send.
public enum FixtureTunnelDNS {
    public enum Received: Equatable, Sendable {
        case bytes([UInt8])
        /// The stop channel became readable; a partial frame is dropped.
        case stopped
        /// End of stream from the client.
        case closed
        case timedOut
        case failed
    }

    public enum End: Error, Equatable, Sendable {
        case stopped, disconnected, closed
        /// No frame began within the idle limit.
        case idle
        /// A frame began but did not complete within its window.
        case frameTimedOut
        case invalidFrame, receiveFailed, sendFailed
        /// The caller could not deliver a receipt.
        case receiptFailed
    }

    public enum Sent: Equatable, Sendable {
        case sent
        /// The stop channel became readable; nothing more is sent.
        case stopped
        case failed
    }

    public enum Event: Equatable, Sendable {
        case answered(nonce: String)
        /// Once, at the first answerable query past the cap.
        case exhausted
    }

    public struct Limits: Sendable {
        public let idleMilliseconds: Int64
        public let frameMilliseconds: Int64
        public let maximumFrameBytes: Int
        public init(idleMilliseconds: Int64, frameMilliseconds: Int64, maximumFrameBytes: Int) {
            self.idleMilliseconds = idleMilliseconds
            self.frameMilliseconds = frameMilliseconds
            self.maximumFrameBytes = maximumFrameBytes
        }
        public static let fixture = Limits(idleMilliseconds: 180_000, frameMilliseconds: 2_000,
                                           maximumFrameBytes: LiveDNSResponder.maximumPacketBytes)
    }

    public static func run(slot: LiveSlotConfiguration, limits: Limits, now: () -> Int64,
                           receive: (_ count: Int, _ timeoutMilliseconds: Int64) -> Received,
                           send: ([UInt8]) -> Sent, event: (Event) -> Bool,
                           pages: LiveTunnelPages? = nil, seen: (LiveTunnelPages.Report) -> Bool = { _ in true }) -> End {
        var replies = LiveSlotServer.Replies()
        var reportedExhausted = false
        /// Exactly `count` bytes: the first by `firstBy`, the rest by the
        /// deadline `completeBy` derives from when the first arrived.
        func read(_ count: Int, firstBy: Int64, completeBy: (Int64) -> Int64) -> Result<(bytes: [UInt8], startedAt: Int64), End> {
            var bytes: [UInt8] = []
            var started: Int64?
            while bytes.count < count {
                let deadline = started.map(completeBy) ?? firstBy
                let left = deadline - now()
                guard left > 0 else { return .failure(started == nil ? .idle : .frameTimedOut) }
                switch receive(count - bytes.count, left) {
                case .bytes(let chunk):
                    guard !chunk.isEmpty, chunk.count <= count - bytes.count else { return .failure(.receiveFailed) }
                    // A result that arrives after its deadline is late, not accepted.
                    guard now() <= deadline else { return .failure(started == nil ? .idle : .frameTimedOut) }
                    if started == nil { started = now() }
                    bytes += chunk
                case .stopped: return .failure(.stopped)
                case .closed: return .failure(started == nil ? .closed : .invalidFrame)
                case .timedOut: return .failure(started == nil ? .idle : .frameTimedOut)
                case .failed: return .failure(.receiveFailed)
                }
            }
            return .success((bytes, started ?? now()))
        }
        while true {
            let window = limits.frameMilliseconds
            let header: (bytes: [UInt8], startedAt: Int64)
            switch read(LiveCSTPHeader.size, firstBy: now() + limits.idleMilliseconds, completeBy: { $0 + window }) {
            case .success(let value): header = value
            case .failure(let end): return end
            }
            guard let frame = LiveCSTPHeader.parse(header.bytes, maximumLength: limits.maximumFrameBytes) else {
                return .invalidFrame
            }
            let frameDeadline = header.startedAt + window
            var payload: [UInt8] = []
            if frame.length > 0 {
                switch read(frame.length, firstBy: frameDeadline, completeBy: { _ in frameDeadline }) {
                case .success(let value): payload = value.bytes
                // The header promised a payload: nothing of it is a cut frame.
                case .failure(let end): return end == .idle ? .frameTimedOut : end == .closed ? .invalidFrame : end
                }
            }
            switch frame.kind {
            case .dpdRequest:
                switch send(LiveCSTPHeader.encode(.dpdResponse)) {
                case .sent: break
                case .stopped: return .stopped
                case .failed: return .sendFailed
                }
            case .disconnect:
                return .disconnected
            case .data:
                if let answer = pages?.receive(payload) {
                    for packet in answer.packets {
                        switch send(LiveCSTPHeader.encode(.data, length: packet.count) + packet) {
                        case .sent: break
                        case .stopped: return .stopped
                        case .failed: return .sendFailed
                        }
                    }
                    guard answer.reports.allSatisfy(seen) else { return .receiptFailed }
                    continue
                }
                if replies.answered >= LiveSlotServer.maximumAnswersPerTunnel {
                    if !reportedExhausted, let dns = slot.dns, let client = LiveDNSResponder.address(slot.address),
                       case .answered = LiveDNSResponder.answer(payload, client: client, dns: dns) {
                        reportedExhausted = true
                        guard event(.exhausted) else { return .receiptFailed }
                    }
                    continue
                }
                var stoppedDuringSend = false
                var delivered = true
                let sent = LiveSlotServer.respond(to: payload, slot: slot, replies: &replies, send: { bytes in
                    let result = send(bytes)
                    if result == .stopped { stoppedDuringSend = true }
                    return result == .sent
                }, events: {
                    if case .dnsQuery(let nonce) = $0 { delivered = event(.answered(nonce: nonce)) }
                })
                guard sent else { return stoppedDuringSend ? .stopped : .sendFailed }
                guard delivered else { return .receiptFailed }
            case .compressed, .dpdResponse, .keepalive:
                break
            }
        }
    }
}
