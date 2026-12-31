import Foundation
import Testing
import VPNCore
@testable import LocalChecks

func address(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }

func connectCheck(
    _ host: String = "192.0.2.1", expect: CheckDefinition.ConnectExpectation? = .connects, id: CheckID = CheckID(),
    timeout: CheckDefinition.Timeout = .three
) throws -> CheckDefinition {
    try CheckDefinition(id: id, kind: .tcpConnect(try VPNEndpoint(host: host, port: 443), expect: expect), timeout: timeout)
}

/// A network that does only what a test tells it to.
final class FakeTransport: CheckTransport, @unchecked Sendable {
    private struct Attempt {
        let address: IPAddressLiteral
        let continuation: CheckedContinuation<ConnectOutcome, Never>
    }

    /// Reports each connection attempt when it starts.
    let started: AsyncStream<IPAddressLiteral>
    /// Reports each attempt that was cancelled.
    let cancelled: AsyncStream<IPAddressLiteral>
    /// Keeps a cancelled attempt running until it is answered.
    let isSlowToStop: Bool
    let lookup = FakeLookup()

    private let start: AsyncStream<IPAddressLiteral>.Continuation
    private let cancel: AsyncStream<IPAddressLiteral>.Continuation
    private let lock = NSLock()
    private var attempts: [Int: Attempt] = [:]
    private var cancelledEarly: Set<Int> = []
    private var count = 0
    /// Answers given at once, by address.
    private let answers: [String: ConnectOutcome]

    init(answers: [String: ConnectOutcome] = [:], isSlowToStop: Bool = false) {
        self.answers = answers
        self.isSlowToStop = isSlowToStop
        (started, start) = AsyncStream.makeStream()
        (cancelled, cancel) = AsyncStream.makeStream()
    }

    var running: [IPAddressLiteral] { lock.withLock { attempts.sorted { $0.key < $1.key }.map(\.value.address) } }

    var attemptCount: Int { lock.withLock { count } }

    /// Ends the oldest running attempt at this address.
    func answer(_ text: String, _ outcome: ConnectOutcome) {
        let attempt = lock.withLock {
            attempts.filter { $0.value.address.rawValue == text }.min { $0.key < $1.key }.flatMap { attempts.removeValue(forKey: $0.key) }
        }
        attempt?.continuation.resume(returning: outcome)
    }

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        let number = lock.withLock { count += 1; return count }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if let answer = answers[address.rawValue] {
                    continuation.resume(returning: answer)
                } else {
                    let isOver = lock.withLock {
                        if cancelledEarly.contains(number), !isSlowToStop { return true }
                        attempts[number] = Attempt(address: address, continuation: continuation)
                        return false
                    }
                    if isOver { continuation.resume(returning: .interrupted) }
                }
                start.yield(address)
            }
        } onCancel: {
            let attempt = lock.withLock {
                cancelledEarly.insert(number)
                return isSlowToStop ? nil : attempts.removeValue(forKey: number)
            }
            attempt?.continuation.resume(returning: .interrupted)
            cancel.yield(address)
        }
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation {
        .addresses([resolver])
    }

    /// As a connection to the address, with this answer once it is made.
    func ask(for site: WebsiteAddress, at address: IPAddressLiteral) async -> AttemptOutcome {
        switch await connect(to: address, port: site.endpoint.port) {
        case .connected: .observed(.answered(status: 200, redirect: nil))
        case .refused: .refused
        case .failed, .notSent: .failed
        case .interrupted: .interrupted
        }
    }

    func lookUp(_ name: String) -> any HostLookup { lookup }
}

/// A lookup whose answers a test sets.
final class FakeLookup: HostLookup, @unchecked Sendable {
    private let lock = NSLock()
    private var current = LookupProgress()
    private var waiter: (count: Int, continuation: CheckedContinuation<LookupProgress, Never>)?
    private var finishes = 0
    private var late: IPAddressLiteral?

    var timesFinished: Int { lock.withLock { finishes } }

    /// Waits until the run has taken this many addresses and wants more.
    func isRead(upTo count: Int) async {
        while lock.withLock({ waiter?.count }) != count { await Task.yield() }
    }

    func set(_ texts: [String], _ state: LookupProgress.State, nameNotFound: Bool = false) {
        let resumed = lock.withLock {
            guard finishes == 0 else { return nil as CheckedContinuation<LookupProgress, Never>? }
            current = LookupProgress(addresses: texts.compactMap(IPAddressLiteral.init(rawValue:)), state: state, nameNotFound: nameNotFound)
            guard let waiter, current.addresses.count > waiter.count || state != .open else { return nil }
            defer { self.waiter = nil }
            return waiter.continuation
        }
        resumed?.resume(returning: lock.withLock { current })
    }

    /// Lets one more address arrive right before the end.
    func addAtFinish(_ text: String) { lock.withLock { late = IPAddressLiteral(rawValue: text) } }

    func progress(beyond count: Int) async -> LookupProgress {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let now = lock.withLock {
                    if current.addresses.count > count || current.state != .open || Task.isCancelled { return current as LookupProgress? }
                    waiter = (count, continuation)
                    return nil
                }
                if let now { continuation.resume(returning: now) }
            }
        } onCancel: {
            let (waiting, now) = lock.withLock {
                defer { waiter = nil }
                return (waiter?.continuation, current)
            }
            waiting?.resume(returning: now)
        }
    }

    func finish() async -> LookupProgress {
        lock.withLock {
            finishes += 1
            if let late { current.addresses.append(late) }
            late = nil
            return current
        }
    }
}
