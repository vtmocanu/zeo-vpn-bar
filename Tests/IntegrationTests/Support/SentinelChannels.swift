import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNHelperCore

struct ChildArgumentRecord: Sendable {
    let role: String
    let processID: Int32
    let bytes: Data?
    let error: Int32?
}

/// Capture the kernel argument/environment channel while each real runner is
/// blocked waiting for its first frame. A failed inspection is retained and
/// must fail the test rather than silently skipping this channel.
final class ChildArgumentCapture: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [ChildArgumentRecord] = []
    var records: [ChildArgumentRecord] { lock.withLock { entries } }

    func capture(_ pid: Int32, role: String) {
        var keys: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var bytes = Data(count: 1 << 20)
        var count = bytes.count
        let code = bytes.withUnsafeMutableBytes { buffer in
            keys.withUnsafeMutableBufferPointer { query in
                sysctl(query.baseAddress!, UInt32(query.count), buffer.baseAddress, &count, nil, 0)
            }
        }
        let error = code == 0 ? nil : errno
        if code == 0 { bytes.count = count }
        lock.withLock {
            entries.append(ChildArgumentRecord(role: role, processID: pid, bytes: code == 0 ? bytes : nil, error: error))
        }
    }
}

/// This scanner enumerates actual JSON string-array values, independently of
/// the production decoder's field allowlist. It sees byte sequences that span
/// chunk boundaries as well as raw, base64url, base64 and hexadecimal copies.
enum SentinelScanner {
    static func carries(_ bytes: Data, _ marker: Data) -> Bool {
        guard !marker.isEmpty else { return false }
        if bytes.range(of: marker) != nil { return true }
        var forms = [
            Base64URLCodec.encode(Array(marker)), marker.base64EncodedString(),
            marker.map { String(format: "%02x", $0) }.joined(),
            marker.map { String(format: "%02X", $0) }.joined(),
        ]
        // Base64 groups three input bytes. In a longer encoded run, a
        // one-/two-byte prefix changes the marker's alignment. Keep only
        // characters whose six bits come entirely from the marker, dropping
        // mixed edge characters so arbitrary prefix/suffix bytes cannot hide
        // it. Short markers retain exact matching to avoid tiny needles.
        if marker.count >= 6 {
            for prefixBytes in 0...2 {
                let padded = Data(repeating: 0, count: prefixBytes) + marker
                let encoded = Array(Base64URLCodec.encode(Array(padded)).utf8)
                let start = (prefixBytes * 8 + 5) / 6
                let end = (prefixBytes + marker.count) * 8 / 6
                let stable = String(decoding: encoded[start..<end], as: UTF8.self)
                forms.append(stable)
                forms.append(stable.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/"))
            }
        }
        if forms.contains(where: { bytes.range(of: Data($0.utf8)) != nil }) { return true }
        let dumped = String(decoding: bytes, as: UTF8.self).split(separator: "\n").compactMap { line -> UInt8? in
            let value = line.trimmingCharacters(in: .whitespaces)
            guard value.hasPrefix("- ") else { return nil }
            return UInt8(value.dropFirst(2))
        }
        if Data(dumped).range(of: marker) != nil { return true }
        guard let value = try? JSONSerialization.jsonObject(with: bytes, options: [.fragmentsAllowed]) else { return false }
        return decodedArrays(value).contains { $0.range(of: marker) != nil }
    }

    private static func decodedArrays(_ value: Any) -> [Data] {
        if let fields = value as? [String: Any] { return fields.values.flatMap(decodedArrays) }
        guard let array = value as? [Any] else { return [] }
        var values = array.flatMap(decodedArrays)
        if let integers = array as? [NSNumber], integers.allSatisfy({
            $0.doubleValue >= 0 && $0.doubleValue <= 255 && $0.doubleValue == Double($0.intValue)
        }) {
            values.append(Data(integers.map { UInt8($0.intValue) }))
        }
        if let chunks = array as? [String], !chunks.isEmpty {
            var decoded = Data()
            for chunk in chunks {
                let expectedBytes = chunk.utf8.count * 6 / 8
                guard let bytes = try? Base64URLCodec.decode(chunk, expectedByteCount: expectedBytes) else { return values }
                decoded.append(contentsOf: bytes)
            }
            values.append(decoded)
        }
        return values
    }

    static func text<T>(_ value: T) -> Data {
        var dumpText = ""
        dump(value, to: &dumpText)
        return Data((String(describing: value) + "\n" + dumpText).utf8)
    }

    /// Control mutates a copy of the exact captured channel, then requires the
    /// same instrument to reject it. The actual channel must be nonempty.
    static func check(_ channel: Data, absent markers: [Data], name: String) throws {
        try #require(!channel.isEmpty, "Empty capture for \(name)")
        for marker in markers {
            #expect(!carries(channel, marker), "Secret in \(name)")
            #expect(carries(channel + marker, marker), "Raw planted control failed for \(name)")
            let encoded = Data(Base64URLCodec.encode(Array(marker)).utf8)
            #expect(carries(channel + encoded, marker), "Encoded planted control failed for \(name)")
        }
    }
}

final class EngineEventCapture: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [EngineEvent] = []
    var events: [EngineEvent] { lock.withLock { entries } }
    func record(_ event: EngineEvent) { lock.withLock { entries.append(event) } }
}

struct CapturingAdapter: EngineAdapter {
    let wrapped: any EngineAdapter
    let capture: EngineEventCapture
    var backend: VPNBackend { wrapped.backend }
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { wrapped.credentialSlots(for: profile) }
    func readiness(for profile: VPNProfile) async -> EngineProfileReadiness { await wrapped.readiness(for: profile) }
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        CapturingSession(wrapped: wrapped.makeSession(profile: profile, attemptID: attemptID, lease: lease), capture: capture)
    }
}

final class CapturingSession: EngineSession, @unchecked Sendable {
    let events: AsyncStream<EngineEvent>
    private let wrapped: any EngineSession
    private let forward: Task<Void, Never>

    init(wrapped: any EngineSession, capture: EngineEventCapture) {
        self.wrapped = wrapped
        let (stream, continuation) = AsyncStream.makeStream(of: EngineEvent.self)
        events = stream
        forward = Task {
            for await event in wrapped.events {
                capture.record(event)
                continuation.yield(event)
            }
            continuation.finish()
        }
    }
    deinit { forward.cancel() }
    func start(credentials: borrowing AttemptCredentials) async { await wrapped.start(credentials: credentials) }
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        await wrapped.submitChallengeResponse(response)
    }
    func cancelChallenge(promptID: ChallengePromptID) async { await wrapped.cancelChallenge(promptID: promptID) }
    func stop() async { await wrapped.stop() }
}

final class TunnelFrameCapture: @unchecked Sendable {
    private let lock = NSLock()
    private var outgoing: [Data] = []
    private var incoming: [Data] = []
    var commands: [Data] { lock.withLock { outgoing } }
    var events: [Data] { lock.withLock { incoming } }
    func command(_ bytes: Data) { lock.withLock { outgoing.append(bytes) } }
    func event(_ bytes: Data) { lock.withLock { incoming.append(bytes) } }
}

struct CapturingTunnelChannels: TunnelChannelFactory {
    let capture: TunnelFrameCapture
    func makeChannel() throws -> (channel: any TunnelChannel, runnerDescriptor: Int32) {
        let pair = try SocketTunnelChannels().makeChannel()
        return (CapturingTunnelChannel(wrapped: pair.channel, capture: capture), pair.runnerDescriptor)
    }
}

final class CapturingTunnelChannel: TunnelChannel, @unchecked Sendable {
    private let wrapped: any TunnelChannel
    private let capture: TunnelFrameCapture
    init(wrapped: any TunnelChannel, capture: TunnelFrameCapture) { self.wrapped = wrapped; self.capture = capture }
    func send(_ command: consuming TunnelRunnerCommand) throws {
        // Encode the actual command before forwarding the same move-only
        // value. No command is substituted and the production codec runs.
        let frame = try RunnerFrameCodec.encode(command)
        frame.withUnsafeBytes { capture.command(Data($0)) }
        try wrapped.send(command)
    }
    func nextEvent() throws -> TunnelRunnerEvent {
        let event = try wrapped.nextEvent()
        let frame = try RunnerFrameCodec.encode(event)
        frame.withUnsafeBytes { capture.event(Data($0)) }
        return event
    }
    func close() { wrapped.close() }
}
