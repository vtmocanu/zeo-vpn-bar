import Dispatch
import dnssd
import VPNCore

/// What the callbacks of one address family have said so far.
struct LookupFamilyState {
    /// It brought an address or said that there is none. An alias on the way is
    /// neither.
    private var hasOutcome = false
    /// The last successful callback announced another one.
    private var isMoreComing = false
    private(set) var hasFailed = false
    private(set) var nameNotFound = false

    var hasReported: Bool { hasOutcome && !isMoreComing }

    mutating func receive(code: Int, flags: DNSServiceFlags, hasAddress: Bool) {
        switch code {
        case Int(kDNSServiceErr_NoError):
            // "More coming" says only that another answer is already waiting.
            // It counts for every success, with an address or without.
            isMoreComing = flags & DNSServiceFlags(kDNSServiceFlagsMoreComing) != 0
            if hasAddress { hasOutcome = true }
        // The flags mean nothing with an error.
        case Int(kDNSServiceErr_NoSuchRecord), Int(kDNSServiceErr_NoSuchName):
            hasOutcome = true
            isMoreComing = false
            if code == Int(kDNSServiceErr_NoSuchName) { nameNotFound = true }
        default:
            hasFailed = true
        }
    }

    mutating func fail() { hasFailed = true }
}

/// Looks a name up as the system does, and can be ended at any moment. The two
/// address families are asked separately: a negative answer does not say which
/// family it is for. Callbacks, waiting and the end all run on one queue.
final class SystemHostLookup: HostLookup, @unchecked Sendable {
    /// What the callback of one family is given.
    private final class Family {
        unowned let lookup: SystemHostLookup
        var service: DNSServiceRef?
        var state = LookupFamilyState()

        init(_ lookup: SystemHostLookup) { self.lookup = lookup }
    }

    private struct Waiter {
        let count: Int
        let continuation: CheckedContinuation<LookupProgress, Never>
    }

    /// More than a run can use; what comes after these is not kept.
    static let maximumAddresses = 32

    private let queue = DispatchQueue(label: "zeo.check.lookup")
    private let name: String
    private let asked: [IPAddressLiteral.Family]
    private var families: [Family] = []
    private var addresses: [IPAddressLiteral] = []
    private var waiter: Waiter?
    private var hasStarted = false
    /// Kept, because the cancellation can come before the wait it ends.
    private var isCancelled = false
    private var final: LookupProgress?
    /// Itself while callbacks can arrive, so they never find it gone.
    private var whileRunning: SystemHostLookup?

    init(_ name: String, families asked: [IPAddressLiteral.Family] = [.ipv4, .ipv6]) {
        self.name = name
        self.asked = asked
    }

    func progress(beyond count: Int) async -> LookupProgress {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                queue.async { [self] in
                    guard !isCancelled else { return continuation.resume(returning: current) }
                    start()
                    release()
                    waiter = Waiter(count: count, continuation: continuation)
                    notify()
                }
            }
        } onCancel: {
            queue.async { [self] in
                isCancelled = true
                release()
            }
        }
    }

    func finish() async -> LookupProgress {
        await withCheckedContinuation { continuation in
            queue.async { [self] in continuation.resume(returning: end()) }
        }
    }

    // MARK: On the queue

    private func start() {
        guard !hasStarted, final == nil else { return }
        hasStarted = true
        whileRunning = self
        for version in asked {
            let version = version == .ipv4 ? kDNSServiceProtocol_IPv4 : kDNSServiceProtocol_IPv6
            let family = Family(self)
            families.append(family)
            // Unretained: `end` stops the callbacks before a family goes away.
            let code = DNSServiceGetAddrInfo(
                &family.service, DNSServiceFlags(kDNSServiceFlagsReturnIntermediates), 0, DNSServiceProtocol(version), name,
                { _, flags, _, code, _, address, _, context in
                    guard let context else { return }
                    let family = Unmanaged<Family>.fromOpaque(context).takeUnretainedValue()
                    family.lookup.receive(family, flags: flags, code: code, address: address)
                },
                Unmanaged.passUnretained(family).toOpaque()
            )
            if code != DNSServiceErrorType(kDNSServiceErr_NoError) || DNSServiceSetDispatchQueue(family.service, queue) != DNSServiceErrorType(kDNSServiceErr_NoError) {
                family.state.fail()
            }
        }
    }

    private func receive(_ family: Family, flags: DNSServiceFlags, code: DNSServiceErrorType, address: UnsafePointer<sockaddr>?) {
        guard final == nil else { return }
        // An intermediate answer, such as an alias, has no address. With an
        // error, neither the flags nor the address mean anything.
        var literal: IPAddressLiteral?
        if code == DNSServiceErrorType(kDNSServiceErr_NoError), flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0, let address {
            literal = SocketAddress.literal(address)
        }
        family.state.receive(code: Int(code), flags: flags, hasAddress: literal != nil)
        if let literal, !addresses.contains(literal) {
            if addresses.count < Self.maximumAddresses { addresses.append(literal) } else { family.state.fail() }
        }
        notify()
    }

    private var current: LookupProgress {
        if let final { return final }
        let state: LookupProgress.State
        if families.contains(where: \.state.hasFailed) {
            // The other family may still bring addresses.
            state = families.allSatisfy { $0.state.hasReported || $0.state.hasFailed } ? .failed : .open
        } else {
            state = !families.isEmpty && families.allSatisfy(\.state.hasReported) ? .settled : .open
        }
        return LookupProgress(addresses: addresses, state: state, nameNotFound: addresses.isEmpty && families.contains(where: \.state.nameNotFound))
    }

    private func notify() {
        guard let waiter else { return }
        let current = current
        if final != nil || current.addresses.count > waiter.count || current.state != .open { release() }
    }

    private func release() {
        waiter?.continuation.resume(returning: current)
        waiter = nil
    }

    private func end() -> LookupProgress {
        if let final { return final }
        let last = current
        final = last
        for family in families {
            if let service = family.service { DNSServiceRefDeallocate(service) }
            family.service = nil
        }
        families = []
        release()
        whileRunning = nil
        return last
    }
}
