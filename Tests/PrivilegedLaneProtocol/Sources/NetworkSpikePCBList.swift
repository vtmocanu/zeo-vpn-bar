import Darwin
import Foundation

/// Measurement 12d corroboration: one snapshot of the kernel's TCP PCB
/// export (`net.inet.tcp.pcblist_n`). The layout is private XNU ABI, read
/// with the published `#pragma pack(4)` offsets of `xinpgen`, `xinpcb_n`,
/// `xsocket_n` and `xtcpcb_n` (checked on build `26B131`). Any framing it
/// cannot read exactly fails the whole snapshot; nothing is guessed.
/// Addresses, ports and sequence numbers stay in memory, never in a record.
public struct NetworkSpikePCBSnapshot: Equatable, Sendable {
    public struct PCB: Equatable, Sendable {
        public let localAddress: [UInt8]
        public let localPort: UInt16
        public let foreignAddress: [UInt8]
        public let foreignPort: UInt16
        /// `inp_gencnt`: the PCB instance's generation.
        public let generation: UInt64
        public let uid: UInt32
        /// `t_state` (TCPS_*).
        public let state: Int32
        public let iss: UInt32
        public let sendUnacknowledged: UInt32
        public let sendMaximum: UInt32
        public let sendNext: UInt32
        /// `t_rxtshift`: retransmission backoff exponent.
        public let retransmitShift: Int32
    }

    public enum Failure: Error, Equatable, Sendable {
        /// The sysctl read itself failed, with its errno.
        case read(Int32)
        /// A record length, kind, order or field extent is not the known layout.
        case framing
        /// The generation changed between header and trailer on every
        /// attempt. (The counts may differ: the header counts PCBs the
        /// caller cannot see.)
        case inconsistent
        /// The export would exceed `maximumBytes`.
        case oversize
        /// The running build is not one whose layout was checked.
        case unverifiedLayout
    }

    public let pcbs: [PCB]

    enum Kind {
        static let socket: UInt32 = 0x001, receiveBuffer: UInt32 = 0x002, sendBuffer: UInt32 = 0x004
        static let stats: UInt32 = 0x008, inpcb: UInt32 = 0x010, tcpcb: UInt32 = 0x020
    }
    /// Exact item lengths on the checked build.
    static let lengths: [UInt32: Int] = [Kind.inpcb: 104, Kind.socket: 104, Kind.receiveBuffer: 32, Kind.sendBuffer: 32,
                                         Kind.stats: 136, Kind.tcpcb: 204]
    static let generationHeaderLength = 24
    /// Per-PCB order emitted by `get_pcblist_n`.
    static let order: [UInt32] = [Kind.inpcb, Kind.socket, Kind.receiveBuffer, Kind.sendBuffer, Kind.stats, Kind.tcpcb]

    /// Parses one export buffer: a 24-byte `xinpgen`, then for each PCB the
    /// six items in `order` (each rounded up to 8 bytes), then a trailing
    /// `xinpgen` whose generation must equal the header's.
    public init(parsing data: [UInt8]) throws(Failure) {
        func u32(_ at: Int) -> UInt32 {
            UInt32(data[at]) | UInt32(data[at + 1]) << 8 | UInt32(data[at + 2]) << 16 | UInt32(data[at + 3]) << 24
        }
        func u64(_ at: Int) -> UInt64 { UInt64(u32(at)) | UInt64(u32(at + 4)) << 32 }
        func be16(_ at: Int) -> UInt16 { UInt16(data[at]) << 8 | UInt16(data[at + 1]) }
        let g = Self.generationHeaderLength
        guard data.count >= 2 * g, u32(0) == UInt32(g) else { throw .framing }
        let headerGeneration = u64(8)
        var offset = g
        var found: [PCB] = []
        while true {
            guard data.count - offset >= 8 else { throw .framing }
            let length = Int(u32(offset))
            if length == g {
                // The trailer: the same generation, and nothing after it.
                guard data.count - offset == g else { throw .framing }
                guard u64(offset + 8) == headerGeneration else { throw .inconsistent }
                break
            }
            var items: [UInt32: Int] = [:]
            for kind in Self.order {
                guard data.count - offset >= 8 else { throw .framing }
                let itemLength = Int(u32(offset))
                guard u32(offset + 4) == kind, itemLength == Self.lengths[kind],
                      data.count - offset >= (itemLength + 7) & ~7 else { throw .framing }
                items[kind] = offset
                offset += (itemLength + 7) & ~7
            }
            guard let i = items[Kind.inpcb], let s = items[Kind.socket], let t = items[Kind.tcpcb] else { throw .framing }
            // IPv4 only (INP_IPV4); IPv6 PCBs are skipped, never matched.
            guard data[i + 44] & 0x1 != 0 else { continue }
            found.append(PCB(localAddress: Array(data[(i + 76)..<(i + 80)]), localPort: be16(i + 18),
                             foreignAddress: Array(data[(i + 60)..<(i + 64)]), foreignPort: be16(i + 16),
                             generation: u64(i + 28), uid: u32(s + 64), state: Int32(bitPattern: u32(t + 36)),
                             iss: u32(t + 72), sendUnacknowledged: u32(t + 48), sendMaximum: u32(t + 52),
                             sendNext: u32(t + 56), retransmitShift: Int32(bitPattern: u32(t + 144))))
        }
        pcbs = found
    }

    /// Builds whose export layout was checked against the published offsets.
    public static let verifiedBuilds: Set<String> = ["26B131"]
    /// Ceiling for one system-wide export read.
    public static let maximumBytes = 8 << 20
    static let attempts = 4

    /// The running macOS build (`kern.osversion`), if readable.
    public static func runningBuild() -> String? {
        var size = 0
        guard sysctlbyname("kern.osversion", nil, &size, nil, 0) == 0, size > 0, size <= 64 else { return nil }
        var bytes = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.osversion", &bytes, &size, nil, 0) == 0 else { return nil }
        return String(decoding: bytes.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    /// Reads the live export, only on a checked build. A buffer too small
    /// for PCBs created after the size probe, or a snapshot whose
    /// generation changed while it was read, is retried within `attempts`.
    public static func read() -> Result<NetworkSpikePCBSnapshot, Failure> {
        guard let build = runningBuild(), verifiedBuilds.contains(build) else { return .failure(.unverifiedLayout) }
        let name = "net.inet.tcp.pcblist_n"
        var last = Failure.read(ENOMEM)
        for _ in 0..<attempts {
            var size = 0
            guard sysctlbyname(name, nil, &size, nil, 0) == 0 else { return .failure(.read(errno)) }
            guard size <= maximumBytes else { return .failure(.oversize) }
            // Headroom for PCBs created between the size probe and the read.
            let capacity = min(size + size / 4 + 4_096, maximumBytes)
            var buffer = [UInt8](repeating: 0, count: capacity)
            size = capacity
            if sysctlbyname(name, &buffer, &size, nil, 0) != 0 {
                if errno == ENOMEM {
                    // Already at the ceiling: the export does not fit.
                    guard capacity < maximumBytes else { return .failure(.oversize) }
                    last = .read(ENOMEM); continue
                }
                return .failure(.read(errno))
            }
            guard size <= capacity else { return .failure(.framing) }
            do throws(Failure) { return .success(try NetworkSpikePCBSnapshot(parsing: Array(buffer[0..<size]))) }
            catch .inconsistent { last = .inconsistent }
            catch { return .failure(error) }
        }
        return .failure(last)
    }

    /// Whether this snapshot shows a PCB owned by a UID other than `own`
    /// (the export crossed the UID boundary). Not evidence about any flow.
    public func crossesUID(own: UInt32) -> Bool { pcbs.contains { $0.uid != own } }
}

/// The held flow's identity for PCB matching: the client's tuple toward the
/// server and its initial sequence from the captured handshake.
public struct NetworkSpikePCBFlow: Equatable, Sendable {
    public let client: [UInt8]
    public let clientPort: UInt16
    public let server: [UInt8]
    public let serverPort: UInt16
    public let iss: UInt32

    public init(client: [UInt8], clientPort: UInt16, server: [UInt8], serverPort: UInt16, iss: UInt32) {
        self.client = client; self.clientPort = clientPort; self.server = server; self.serverPort = serverPort; self.iss = iss
    }

    public init(_ anchor: NetworkSpikeTCPAnchor) {
        self.init(client: anchor.client, clientPort: anchor.clientPort, server: anchor.server, serverPort: anchor.serverPort,
                  iss: anchor.clientISN)
    }

    func tupleMatches(_ p: NetworkSpikePCBSnapshot.PCB) -> Bool {
        p.localAddress == client && p.localPort == clientPort && p.foreignAddress == server && p.foreignPort == serverPort
    }
}

/// One PCB sample's outcome. Only `matched` and `absent` are valid
/// snapshots; `absent` covers only the sample's own instant.
public enum NetworkSpikePCBSample: Equatable, Sendable {
    public struct State: Codable, Equatable, Sendable {
        public let state: Int32
        public let retransmitShift: Int32
        /// Unacknowledged bytes in flight (`snd_max - snd_una`), and how far
        /// `snd_nxt` sat behind `snd_max` at the sample: sequence positions
        /// only, not evidence that any bytes were sent.
        public let inFlight: UInt32
        public let nextBehindMaximum: UInt32
    }

    /// The pinned PCB: same tuple, initial sequence and generation.
    case matched(State)
    /// A valid snapshot without the pinned PCB.
    case absent
    /// A valid snapshot with the tuple held by another PCB instance (a
    /// different generation or initial sequence): the original is absent.
    case replaced
    /// The read or parse failed.
    case failed(NetworkSpikePCBSnapshot.Failure)
    /// No read was attempted at this instant.
    case skipped

    public var valid: Bool {
        switch self {
        case .matched, .absent, .replaced: true
        case .failed, .skipped: false
        }
    }
}

/// The two-step PCB gate. Cross-UID visibility only shows the export can
/// cross that boundary; the sampler is usable only once the actual held
/// flow is found (tuple and initial sequence), and its generation is then
/// pinned for every later sample.
public struct NetworkSpikePCBTracker: Equatable, Sendable {
    public enum Gate: String, Codable, Equatable, Sendable {
        /// No valid snapshot has been read yet.
        case pending
        /// No valid snapshot crossed the UID boundary.
        case noCrossUID
        /// The export crossed it, but the held flow has not been found.
        case flowNotFound
        /// The held flow was found; its generation is pinned.
        case pinned
    }

    public let flow: NetworkSpikePCBFlow
    public let ownUID: UInt32
    public private(set) var crossedUID = false
    public private(set) var pinnedGeneration: UInt64?
    /// Set at the fault request: no initial match is accepted after it.
    public private(set) var pinningClosed = false

    public init(flow: NetworkSpikePCBFlow, ownUID: UInt32) { self.flow = flow; self.ownUID = ownUID }

    /// The fault-request boundary. Eligibility is frozen: a flow not pinned
    /// by now stays unpinned, and later samples are `skipped`.
    public mutating func closePinning() { pinningClosed = true }

    public var gate: Gate {
        if pinnedGeneration != nil { return .pinned }
        return crossedUID ? .flowNotFound : .noCrossUID
    }

    /// Before the fault: tries to pin the held flow. Until it is pinned,
    /// every sample is `skipped` as evidence about the flow.
    public mutating func pin(_ read: Result<NetworkSpikePCBSnapshot, NetworkSpikePCBSnapshot.Failure>) -> NetworkSpikePCBSample {
        let snapshot: NetworkSpikePCBSnapshot
        switch read {
        case .failure(let f): return .failed(f)
        case .success(let s): snapshot = s
        }
        if snapshot.crossesUID(own: ownUID) { crossedUID = true }
        guard pinnedGeneration == nil else { return sample(read) }
        guard crossedUID, !pinningClosed else { return .skipped }
        let candidates = snapshot.pcbs.filter { flow.tupleMatches($0) && $0.iss == flow.iss }
        // Exactly one PCB must carry the held identity.
        guard candidates.count == 1, let pcb = candidates.first else { return .skipped }
        pinnedGeneration = pcb.generation
        return .matched(Self.state(pcb))
    }

    /// After pinning: the pinned PCB's state, or its absence.
    public func sample(_ read: Result<NetworkSpikePCBSnapshot, NetworkSpikePCBSnapshot.Failure>) -> NetworkSpikePCBSample {
        guard let pinnedGeneration else { return .skipped }
        switch read {
        case .failure(let f): return .failed(f)
        case .success(let snapshot):
            let onTuple = snapshot.pcbs.filter { flow.tupleMatches($0) }
            if let pcb = onTuple.first(where: { $0.generation == pinnedGeneration && $0.iss == flow.iss }) {
                return .matched(Self.state(pcb))
            }
            return onTuple.isEmpty ? .absent : .replaced
        }
    }

    static func state(_ p: NetworkSpikePCBSnapshot.PCB) -> NetworkSpikePCBSample.State {
        .init(state: p.state, retransmitShift: p.retransmitShift, inFlight: p.sendMaximum &- p.sendUnacknowledged,
              nextBehindMaximum: p.sendMaximum &- p.sendNext)
    }
}

/// The bounded PCB sample record of one window: each sample's actual time
/// (driver monotonic microseconds from the taken trigger), the timeline
/// point it was taken for, if any, and its outcome. Only `matched` carries
/// state. Counts, offsets and states only; nothing identifies the flow.
public struct NetworkSpikePCBTimeline: Equatable, Sendable {
    public static let maximumSamples = 128

    public struct Entry: Codable, Equatable, Sendable {
        public enum Outcome: String, Codable, Equatable, Sendable { case matched, absent, replaced, failed, skipped }
        public let offsetMilliseconds: Int64
        public let point: NetworkSpikePCBPoint?
        public let outcome: Outcome
        public let state: NetworkSpikePCBSample.State?
    }

    public private(set) var entries: [Entry] = []
    /// Samples beyond `maximumSamples` were dropped: the record is incomplete.
    public private(set) var limitExceeded = false

    public init() {}

    public mutating func append(_ sample: NetworkSpikePCBSample, at offsetMicroseconds: Int64, point: NetworkSpikePCBPoint? = nil) {
        guard entries.count < Self.maximumSamples else { limitExceeded = true; return }
        let (outcome, state): (Entry.Outcome, NetworkSpikePCBSample.State?) = switch sample {
            case .matched(let s): (.matched, s)
            case .absent: (.absent, nil)
            case .replaced: (.replaced, nil)
            case .failed: (.failed, nil)
            case .skipped: (.skipped, nil)
        }
        entries.append(.init(offsetMilliseconds: offsetMicroseconds / 1_000, point: point, outcome: outcome, state: state))
    }
}

/// The record form: the gate reached and the bounded timeline.
public struct NetworkSpikePCBSummary: Codable, Equatable, Sendable {
    public let gate: NetworkSpikePCBTracker.Gate
    /// The held flow was pinned before the fault request; otherwise
    /// corroboration is `pcbUnavailable` for this window.
    public let pinnedBeforeFault: Bool
    public let entries: [NetworkSpikePCBTimeline.Entry]
    public let limitExceeded: Bool

    public init(gate: NetworkSpikePCBTracker.Gate, pinnedBeforeFault: Bool, timeline: NetworkSpikePCBTimeline) {
        self.gate = gate; self.pinnedBeforeFault = pinnedBeforeFault
        entries = timeline.entries; limitExceeded = timeline.limitExceeded
    }

    public var unavailable: Bool { !pinnedBeforeFault || limitExceeded }
}
