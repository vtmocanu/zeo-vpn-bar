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
        /// `inp_flags`. Only `INP_BOUND_IF` is read: the socket is bound to
        /// an interface. The export carries no bound or last outgoing
        /// interface index, so neither is observed here.
        public let flags: UInt32

        public init(localAddress: [UInt8], localPort: UInt16, foreignAddress: [UInt8], foreignPort: UInt16, generation: UInt64,
                    uid: UInt32, state: Int32, iss: UInt32, sendUnacknowledged: UInt32, sendMaximum: UInt32, sendNext: UInt32,
                    retransmitShift: Int32, flags: UInt32 = 0) {
            self.localAddress = localAddress; self.localPort = localPort; self.foreignAddress = foreignAddress
            self.foreignPort = foreignPort; self.generation = generation; self.uid = uid; self.state = state; self.iss = iss
            self.sendUnacknowledged = sendUnacknowledged; self.sendMaximum = sendMaximum; self.sendNext = sendNext
            self.retransmitShift = retransmitShift; self.flags = flags
        }

        /// `INP_BOUND_IF` (0x4000 in XNU's `in_pcb.h`).
        public static let boundInterfaceFlag: UInt32 = 0x0000_4000
        public var boundInterface: Bool { flags & Self.boundInterfaceFlag != 0 }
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
                             sendNext: u32(t + 56), retransmitShift: Int32(bitPattern: u32(t + 144)), flags: u32(i + 36)))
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

    /// Measurement 12f decoder check on the running build: one loopback
    /// connection bound to `lo0` with `IP_BOUND_IF` and one unbound. True
    /// only when the live export shows exactly one PCB for each with the
    /// expected `INP_BOUND_IF` value; nil when the sockets could not be set
    /// up within `timeoutMilliseconds` per connect or the export could not
    /// be read, so nothing is concluded and the caller never stalls.
    public static func bindingDecoderCheck(timeoutMilliseconds: Int32 = 500) -> Bool? {
        let loopback = if_nametoindex("lo0")
        guard loopback != 0 else { return nil }
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        guard listener >= 0 else { return nil }
        defer { close(listener) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let listening = withUnsafeMutablePointer(to: &address) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(listener, sa, length) == 0 && listen(listener, 2) == 0 && getsockname(listener, sa, &length) == 0
            }
        }
        guard listening else { return nil }
        func connected(bound: Bool) -> (Int32, UInt16)? {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { return nil }
            var index = loopback
            let ready = !bound || setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0
            // A non-blocking connect bounded by poll, then the socket's own error.
            let flags = fcntl(fd, F_GETFL)
            var ok = ready && flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0
            if ok {
                let started = withUnsafePointer(to: &address) { p in
                    p.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, length) }
                }
                if started != 0 {
                    var waiter = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    var error: Int32 = 0; var errorLength = socklen_t(MemoryLayout<Int32>.size)
                    ok = errno == EINPROGRESS && poll(&waiter, 1, timeoutMilliseconds) == 1
                        && getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &errorLength) == 0 && error == 0
                }
            }
            var mine = sockaddr_in(); var mineLength = socklen_t(MemoryLayout<sockaddr_in>.size)
            let named = ok && withUnsafeMutablePointer(to: &mine) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &mineLength) == 0 }
            }
            guard named else { close(fd); return nil }
            return (fd, UInt16(bigEndian: mine.sin_port))
        }
        guard let boundSocket = connected(bound: true) else { return nil }
        defer { close(boundSocket.0) }
        guard let unboundSocket = connected(bound: false) else { return nil }
        defer { close(unboundSocket.0) }
        guard case .success(let snapshot) = read() else { return nil }
        let server = UInt16(bigEndian: address.sin_port)
        func flag(_ port: UInt16) -> Bool? {
            let own = snapshot.pcbs.filter { $0.localPort == port && $0.foreignPort == server && $0.localAddress == [127, 0, 0, 1] }
            return own.count == 1 ? own[0].boundInterface : nil
        }
        guard let b = flag(boundSocket.1), let u = flag(unboundSocket.1) else { return false }
        return b && !u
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
        /// Measurement 12f: `INP_BOUND_IF` was set at the sample.
        public var boundInterface: Bool = false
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
              nextBehindMaximum: p.sendMaximum &- p.sendNext, boundInterface: p.boundInterface)
    }
}

/// The bounded PCB sample record of one window. Each read keeps its start
/// and end (driver monotonic microseconds from trigger receipt, stored as
/// milliseconds): the export does not say when inside that interval the PCB
/// was observed. The mark points carry their own times. Counts, offsets and
/// states only; nothing identifies the flow.
public struct NetworkSpikePCBTimeline: Equatable, Sendable {
    public static let maximumSamples = 128

    public struct Entry: Codable, Equatable, Sendable {
        public enum Outcome: String, Codable, Equatable, Sendable { case matched, absent, replaced, failed, skipped }
        public let startMilliseconds: Int64
        public let endMilliseconds: Int64
        /// The mark this read was taken for, if any.
        public let point: NetworkSpikePCBPoint?
        public let outcome: Outcome
        public let state: NetworkSpikePCBSample.State?
    }

    public enum Phase: String, Codable, Equatable, Sendable {
        /// The read ended before the fault request.
        case preFault
        /// The read overlapped the interval from fault request to verified
        /// completion, or a boundary is unknown: transition evidence.
        case transition
        /// The read started after verified completion.
        case postFault
    }

    public private(set) var entries: [Entry] = []
    /// Samples beyond `maximumSamples` were dropped: the record is incomplete.
    public private(set) var limitExceeded = false
    public private(set) var faultRequestMilliseconds: Int64?
    public private(set) var faultCompleteMilliseconds: Int64?

    public init() {}

    public mutating func append(_ sample: NetworkSpikePCBSample, start: Int64, end: Int64, point: NetworkSpikePCBPoint? = nil) {
        guard entries.count < Self.maximumSamples else { limitExceeded = true; return }
        let (outcome, state): (Entry.Outcome, NetworkSpikePCBSample.State?) = switch sample {
            case .matched(let s): (.matched, s)
            case .absent: (.absent, nil)
            case .replaced: (.replaced, nil)
            case .failed: (.failed, nil)
            case .skipped: (.skipped, nil)
        }
        entries.append(.init(startMilliseconds: start / 1_000, endMilliseconds: max(start, end) / 1_000, point: point,
                             outcome: outcome, state: state))
    }

    public mutating func marked(_ point: NetworkSpikePCBPoint, at offset: Int64) {
        switch point {
        case .faultRequest: faultRequestMilliseconds = faultRequestMilliseconds ?? offset / 1_000
        case .faultComplete: faultCompleteMilliseconds = faultCompleteMilliseconds ?? offset / 1_000
        case .checkpoint: break
        }
    }

    /// An entry's phase against the recorded fault boundaries. Without a
    /// fault request every read is pre-fault; a straddling read, or one after
    /// the request with no recorded completion, is transition.
    public func phase(_ e: Entry) -> Phase {
        guard let request = faultRequestMilliseconds else { return .preFault }
        if e.endMilliseconds < request { return .preFault }
        if let complete = faultCompleteMilliseconds, e.startMilliseconds > complete { return .postFault }
        return .transition
    }
}

/// The record form: the gate reached and the bounded timeline.
public struct NetworkSpikePCBSummary: Codable, Equatable, Sendable {
    public let gate: NetworkSpikePCBTracker.Gate
    /// The held flow was pinned before the fault request; otherwise
    /// corroboration is `pcbUnavailable` for this window.
    public let pinnedBeforeFault: Bool
    public let entries: [NetworkSpikePCBTimeline.Entry]
    public let phases: [NetworkSpikePCBTimeline.Phase]
    public let faultRequestMilliseconds: Int64?
    public let faultCompleteMilliseconds: Int64?
    public let limitExceeded: Bool

    public init(gate: NetworkSpikePCBTracker.Gate, pinnedBeforeFault: Bool, timeline: NetworkSpikePCBTimeline) {
        self.gate = gate; self.pinnedBeforeFault = pinnedBeforeFault
        entries = timeline.entries; phases = timeline.entries.map(timeline.phase)
        faultRequestMilliseconds = timeline.faultRequestMilliseconds; faultCompleteMilliseconds = timeline.faultCompleteMilliseconds
        limitExceeded = timeline.limitExceeded
    }

    public var unavailable: Bool { !pinnedBeforeFault || limitExceeded }
}

/// Measurement 12d PCB corroboration on its own thread, so the capture
/// drain never waits for a system-wide export read. It reads every
/// `cadence`, and at once when `checkpoint` or `faultComplete` is marked.
/// `faultRequest` closes pinning under the lock before the fault is
/// applied; a read already in flight applies its result after that, so it
/// can never establish the initial match. The reader and clock are
/// injected so the races are testable.
public final class NetworkSpikePCBSampler: @unchecked Sendable {
    public typealias Reader = @Sendable () -> Result<NetworkSpikePCBSnapshot, NetworkSpikePCBSnapshot.Failure>

    private let lock = NSLock()
    /// Serialises `finish`: the caller holding it owns the terminal
    /// decision; an overlapping caller waits (bounded by the owner's
    /// timeout) and then shares the cached result.
    private let finishing = NSLock()
    private let wake = DispatchSemaphore(value: 0)
    private let exited = DispatchSemaphore(value: 0)
    private let origin: Int64
    private let now: @Sendable () -> Int64
    private let reader: Reader
    private let cadence: Double
    private var tracker: NetworkSpikePCBTracker
    private var timeline = NetworkSpikePCBTimeline()
    private var pending: [NetworkSpikePCBPoint] = []
    private var stopping = false, started = false, faultRequested = false
    /// The terminal result, fixed by the first `finish` that decides it:
    /// a summary once the thread exited, or nil if it did not in time.
    private var terminal: NetworkSpikePCBSummary??

    /// `origin` is trigger receipt on the driver's monotonic clock (`now`).
    public init(anchor: NetworkSpikeTCPAnchor, ownUID: UInt32, origin: Int64, now: @escaping @Sendable () -> Int64,
                reader: @escaping Reader = { NetworkSpikePCBSnapshot.read() }, cadence: Double = 0.5) {
        tracker = NetworkSpikePCBTracker(flow: NetworkSpikePCBFlow(anchor), ownUID: ownUID)
        self.origin = origin; self.now = now; self.reader = reader; self.cadence = cadence
    }

    public func start() {
        let go: Bool = lock.withLock {
            guard !started, !stopping else { return false }
            started = true; return true
        }
        guard go else { return }
        let thread = Thread { [self] in run() }
        thread.name = "spike-pcb-sampler"
        thread.start()
    }

    public func mark(_ point: NetworkSpikePCBPoint) {
        let at = now() - origin
        // Once shutdown has begun, a mark never changes the timeline.
        let accepted: Bool = lock.withLock {
            guard !stopping else { return false }
            timeline.marked(point, at: at)
            if point == .faultRequest { faultRequested = true; tracker.closePinning() } else { pending.append(point) }
            return true
        }
        if accepted, point != .faultRequest { wake.signal() }
    }

    /// Stops the thread and waits at most `timeout` seconds for it to exit.
    /// The first call fixes the result; later calls return the same one.
    public func finish(timeout: Double = 2) -> NetworkSpikePCBSummary? {
        finishing.withLock { decide(timeout: timeout) }
    }

    private func decide(timeout: Double) -> NetworkSpikePCBSummary? {
        let decided: NetworkSpikePCBSummary?? = lock.withLock {
            if let terminal { return .some(terminal) }
            stopping = true
            return nil
        }
        if let decided { return decided }
        let wasStarted = lock.withLock { started }
        if wasStarted {
            wake.signal()
            guard exited.wait(timeout: .now() + timeout) == .success else {
                lock.withLock { terminal = .some(nil) }
                return nil
            }
        }
        return lock.withLock {
            let summary = NetworkSpikePCBSummary(gate: tracker.gate, pinnedBeforeFault: faultRequested && tracker.pinnedGeneration != nil,
                                                 timeline: timeline)
            terminal = .some(summary)
            return summary
        }
    }

    private func run() {
        defer { exited.signal() }
        while true {
            let point: NetworkSpikePCBPoint?? = lock.withLock { stopping ? nil : .some(pending.isEmpty ? nil : pending.removeFirst()) }
            guard let point else { return }
            let start = now() - origin
            let read = reader()
            let end = now() - origin
            lock.withLock {
                // Once stopping, a late read never changes the timeline.
                guard !stopping else { return }
                let sample = tracker.pinnedGeneration == nil ? tracker.pin(read) : tracker.sample(read)
                timeline.append(sample, start: start, end: end, point: point)
            }
            if lock.withLock({ pending.isEmpty && !stopping }) { _ = wake.wait(timeout: .now() + cadence) }
        }
    }
}
