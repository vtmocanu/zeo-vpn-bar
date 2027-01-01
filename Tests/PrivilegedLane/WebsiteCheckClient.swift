#if DEBUG
import Darwin
import Foundation
@testable import LocalChecks
import Network
import os
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import Security
import VPNCore

// PRD #138's root case, the part that runs as the desktop user: the product's own
// request for a page through a tunnel, and the controls. Nothing here answers for
// the network; the root side captures.

/// This Mac's clock as the capture uses it, and one that nobody can set. Both in
/// microseconds.
struct WebsiteCheckMoment: Codable, Equatable {
    let wall: Int64
    let steady: Int64
    /// Whether both clocks were read at the same time, as far as it matters.
    var isSure = true

    /// The two clocks are read one after the other. On a busy Mac time can pass in
    /// between, so this tries again until they belong together. A moment for which they
    /// never did says so, and the case proves nothing with it.
    static func now() -> WebsiteCheckMoment {
        func steady() -> UInt64 { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) }
        var before = steady(), wall = clock_gettime_nsec_np(CLOCK_REALTIME), after = steady()
        func isSure() -> Bool { after - before <= 50_000 }
        for _ in 0..<100 where !isSure() {
            (before, wall) = (steady(), clock_gettime_nsec_np(CLOCK_REALTIME))
            after = steady()
        }
        return WebsiteCheckMoment(wall: Int64(wall / 1_000), steady: Int64((before + (after - before) / 2) / 1_000), isSure: isSure())
    }

    /// Another moment of the steady clock. The case demands that both went on evenly.
    func at(steady other: Int64) -> WebsiteCheckMoment { WebsiteCheckMoment(wall: wall + other - steady, steady: other, isSure: isSure) }
}

/// One page, as a check would ask for it: the typed name and the address that the
/// case chose for it.
struct WebsiteCheckPage: Codable, Equatable {
    let slot: Int
    let name: String
    let address: String
    /// The run's own issuer, trusted by this one request only.
    let root: Data
}

/// What the root case asks of its client beside the bound check's orders.
enum WebsiteCheckOrder: Codable, Equatable {
    /// The tunnel of this profile slot is `interface` from now on.
    case begin(slot: Int, interface: String)
    /// Which interface the system would take for other programs' traffic.
    case way(address: String)
    /// The product's whole request, waiting for how it ends. Cancelled after eight
    /// seconds.
    case ask(WebsiteCheckPage)
    /// The same without waiting. It goes on until `end`.
    case start(WebsiteCheckPage)
    /// The parts of the product's request, with its own queue held from the moment
    /// its relay took the connection: the check of the certificate has to wait.
    case startHeld(WebsiteCheckPage)
    /// Which of the started ones still wait.
    case waiting
    /// Tells the product that the slot's tunnel is gone, and waits until the
    /// connections of all started ones are closed. The held queue stays held.
    case end(slot: Int)
    /// Lets the held queue go on, and waits for the result.
    case release
    /// An unbound connection: the proof that the capture sees a packet there.
    case connect(address: String, port: UInt16)
    /// Closes those.
    case disconnect
    /// An ordinary lookup, without waiting for an answer.
    case lookUp(name: String)
    /// A check of a certificate that may fetch what it wants, without waiting.
    case evaluate(name: String, root: Data, chain: [Data])
}

struct WebsiteCheckReply: Codable, Equatable {
    struct End: Codable, Equatable {
        let address: String
        /// When its connection was closed. Before "told" if it had ended by itself.
        let closed: WebsiteCheckMoment
        /// Read by the thread that closed it. Otherwise it was closed by then.
        let isExact: Bool
        /// It had ended by itself before, or ended in another way than by being told.
        let wasOver: Bool
        /// Nil for the held one, which has none yet.
        let result: String?
    }

    var index: UInt32?
    /// How a request ended, from a closed list.
    var result: String?
    /// The addresses of those that still wait.
    var waiting: [String]?
    /// Whether the queue is held. After `end`: from before "told" until the relay
    /// had closed its connection.
    var isHeld: Bool?
    var told: WebsiteCheckMoment?
    var ends: [End]?
}

actor WebsiteCheckClient {
    /// `end`: why its relay ended. Nil when it never had one.
    private typealias Ended = (outcome: AttemptOutcome, closed: WebsiteCheckMoment, isExact: Bool, end: PageRelay.End?)

    private struct Held {
        let address: String
        let relay: PageRelay
        let request: WebsiteRequest
        let task: Task<AttemptOutcome, Never>
        let queue: HeldQueue
    }

    /// Holds a queue at most once. Once it was let go it is never held again, also
    /// when the relay says only then that it took the connection.
    private final class HeldQueue: Sendable {
        private enum State { case pending, held, released }
        private let state = OSAllocatedUnfairLock(initialState: State.pending)
        private let queue: DispatchQueue

        init(_ queue: DispatchQueue) { self.queue = queue }

        var isHeld: Bool { state.withLock { $0 == .held } }

        func hold() {
            state.withLock {
                guard $0 == .pending else { return }
                queue.suspend()
                $0 = .held
            }
        }

        func letGo() {
            state.withLock {
                if $0 == .held { queue.resume() }
                $0 = .released
            }
        }
    }

    private let states = TunnelStates()
    private var paths: [Int: TunnelPath] = [:]
    private var running: [(address: String, task: Task<Ended, Never>)] = []
    private var finished: Set<String> = []
    private var held: Held?
    private var open: [Int32] = []
    /// Kept until the process ends, so that a check of a certificate can go on.
    private var trusts: [SecTrust] = []
    private let background = DispatchQueue(label: "zeo.lane.website-control")

    func follow(_ order: WebsiteCheckOrder) async throws -> WebsiteCheckReply {
        switch order {
        case .begin(let slot, let interface):
            guard let path = TunnelPath(interfaceName: interface) else { throw LaneMessageError.malformedHeader }
            paths[slot] = path
            states.set(.usable(path), for: try profile(slot))
            return WebsiteCheckReply(index: path.interfaceIndex)
        case .way(let text):
            guard let address = IPAddressLiteral(rawValue: text) else { throw LaneMessageError.malformedHeader }
            guard case .interface(let index) = await RouteQuestion.ask(address) else { return WebsiteCheckReply() }
            return WebsiteCheckReply(index: index)
        case .ask(let page):
            let (site, address, anchors, binding) = try parts(page)
            let asked = Task { await TunnelSockets(binding: binding).ask(for: site, at: address, anchors: anchors) }
            let limit = Task {
                try await Task.sleep(for: .seconds(8))
                asked.cancel()
            }
            defer { limit.cancel() }
            return WebsiteCheckReply(result: Self.text(await asked.value))
        case .start(let page):
            let (site, address, anchors, binding) = try parts(page)
            running.append((page.address, Task {
                let relay = OSAllocatedUnfairLock<PageRelay?>(initialState: nil)
                let outcome = await TunnelSockets(binding: binding).ask(for: site, at: address, anchors: anchors) { mine in relay.withLock { $0 = mine } }
                let now = WebsiteCheckMoment.now(), mine = relay.withLock { $0 }
                finished.insert(page.address)
                // The request returns only after its relay ended, so nobody waits here.
                let end = await mine?.whenOver(), closed = mine?.closed.map { now.at(steady: Int64($0 / 1_000)) }
                return (outcome, closed ?? now, closed != nil, end)
            }))
            return WebsiteCheckReply()
        case .startHeld(let page):
            return WebsiteCheckReply(result: try await startHeld(page))
        case .waiting:
            return WebsiteCheckReply(waiting: running.map(\.address).filter { !finished.contains($0) }, isHeld: held?.queue.isHeld ?? false)
        case .end(let slot):
            return try await end(slot)
        case .release:
            guard let held else { throw LaneMessageError.malformedHeader }
            self.held = nil
            held.queue.letGo()
            return WebsiteCheckReply(result: Self.text(await held.task.value))
        case .connect(let address, let port):
            try connect(address, port)
            return WebsiteCheckReply()
        case .disconnect:
            for descriptor in open { close(descriptor) }
            open = []
            return WebsiteCheckReply()
        case .lookUp(let name):
            // The system asks; whether anybody answers does not matter.
            Thread.detachNewThread {
                var list: UnsafeMutablePointer<addrinfo>?
                if getaddrinfo(name, nil, nil, &list) == 0 { freeaddrinfo(list) }
            }
            return WebsiteCheckReply()
        case .evaluate(let name, let root, let chain):
            try evaluate(name, root, chain)
            return WebsiteCheckReply()
        }
    }

    // MARK: The product

    private func parts(_ page: WebsiteCheckPage) throws -> (WebsiteAddress, IPAddressLiteral, [SecCertificate], TunnelBinding) {
        let profile = try profile(page.slot)
        guard let path = paths[page.slot], let address = IPAddressLiteral(rawValue: page.address),
              let root = SecCertificateCreateWithData(nil, page.root as CFData) else { throw LaneMessageError.malformedHeader }
        let binding = TunnelBinding(path: path) { [states] in states.whileCurrent(path, of: profile, $0) }
        return (try WebsiteAddress("https://" + page.name + "/"), address, [root], binding)
    }

    /// The same parts in the same order as in `ask`, which gives nobody its queue.
    /// Nil when it is on its way, or why it is not.
    private func startHeld(_ page: WebsiteCheckPage) async throws -> String? {
        guard held == nil else { throw LaneMessageError.malformedHeader }
        let (site, address, anchors, binding) = try parts(page)
        let server = OpenSocket()
        let connected = await SocketOperation.run(interrupted: { ConnectOutcome.interrupted }) {
            ConnectAttempt(operation: $0, address: address, port: site.endpoint.port, tunnel: binding, heir: server)
        }
        guard connected == .connected else { return "held-not-connected" }
        guard let folder = RelayFolder.parent, let relay = PageRelay.start(server, tunnel: binding, in: folder) else { return "held-no-relay" }
        let request = WebsiteRequest(site, to: .unix(path: relay.path), relay: relay, anchors: anchors)
        let queue = HeldQueue(request.queue)
        relay.whenAdmitted { if $0 { queue.hold() } }
        held = Held(address: page.address, relay: relay, request: request, task: Task { await request.answer() }, queue: queue)
        return nil
    }

    private func end(_ slot: Int) async throws -> WebsiteCheckReply {
        let profile = try profile(slot)
        let over = finished, wasHeld = held?.queue.isHeld ?? false
        let told = WebsiteCheckMoment.now()
        // As the product does: first nobody may write any more, then the checks end.
        states.set(.unavailable(.notConnected), for: profile)
        for run in running { run.task.cancel() }
        held?.task.cancel()
        held?.relay.stop()
        var ends: [WebsiteCheckReply.End] = []
        if let held {
            // The relay's own thread says when it closed, and whether it was told to.
            let end = await held.relay.whenOver()
            guard let closed = held.relay.closed.map({ told.at(steady: Int64($0 / 1_000)) }) else { throw LaneMessageError.malformedHeader }
            let isLater = closed.steady >= told.steady
            ends.append(.init(address: held.address, closed: closed, isExact: true, wasOver: !isLater || !Self.wasTold(end), result: nil))
        }
        for run in running {
            let (outcome, closed, isExact, end) = await run.task.value, isLater = closed.steady >= told.steady
            // A server can close right after "told", and the result is "interrupted" all
            // the same. Without a relay there is only the time to go by.
            let wasOver = !isLater || over.contains(run.address) || end.map { !Self.wasTold($0) } ?? false
            ends.append(.init(address: run.address, closed: closed, isExact: isExact, wasOver: wasOver, result: Self.text(outcome)))
        }
        (running, finished) = ([], [])
        return WebsiteCheckReply(isHeld: wasHeld && held?.queue.isHeld == true, told: told, ends: ends)
    }

    private static func wasTold(_ end: PageRelay.End) -> Bool { [.stopped, .periodOver].contains(end) }

    private func profile(_ slot: Int) throws -> ProfileID {
        guard let profile = AuthAgentSetup.profiles[slot] else { throw LaneMessageError.malformedHeader }
        return profile.id
    }

    private static func text(_ outcome: AttemptOutcome) -> String {
        switch outcome {
        case .refused: "refused"
        case .failed: "failed"
        case .notSent: "not-sent"
        case .interrupted: "interrupted"
        case .observed(.answered(let status, _)): "answered-\(status)"
        case .observed(.certificateNotTrusted): "certificate-not-trusted"
        case .observed(.encryptionFailed): "encryption-failed"
        case .observed(.invalidResponse): "invalid-response"
        case .observed(.noResponse): "no-response"
        case .observed: "other"
        }
    }

    // MARK: Controls

    private func connect(_ text: String, _ port: UInt16) throws {
        guard let literal = IPAddressLiteral(rawValue: text), literal.family == .ipv4 else { throw LaneMessageError.malformedHeader }
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0, fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0, fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else {
            if descriptor >= 0 { close(descriptor) }
            throw LaneMessageError.ioFailure
        }
        open.append(descriptor)
        // Nobody answers. The capture tells whether it left.
        _ = SocketAddress(literal, port: port).connect(descriptor)
    }

    private func evaluate(_ name: String, _ root: Data, _ chain: [Data]) throws {
        let certificates = chain.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        let methods = kSecRevocationUseAnyAvailableMethod | kSecRevocationRequirePositiveResponse
        var made: SecTrust?
        guard !certificates.isEmpty, certificates.count == chain.count, let anchor = SecCertificateCreateWithData(nil, root as CFData),
              let revocation = SecPolicyCreateRevocation(methods),
              SecTrustCreateWithCertificates(certificates as CFArray, [SecPolicyCreateSSL(true, name as CFString), revocation] as CFArray, &made) == errSecSuccess,
              let trust = made, SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, true) == errSecSuccess else { throw LaneMessageError.malformedHeader }
        trusts.append(trust)
        // Called on the queue that it is given, as the system demands.
        try background.sync {
            guard SecTrustEvaluateAsyncWithError(trust, background, { _, _, _ in }) == errSecSuccess else { throw LaneMessageError.ioFailure }
        }
    }
}
#endif
