import Darwin
import Foundation
import VPNCore

/// Looks a server's name up as every other program on this Mac does.
enum NameLookup {
    /// IPv4 only, in the system's order. Empty when there is none, and at once
    /// when the task is cancelled: the system's call goes on in its own thread
    /// and nobody waits for it.
    static func addresses(of host: String) async -> [IPAddressLiteral] {
        await firstAnswer { resolve(host) }
    }

    /// Without a free place the name has no address, as when the system does
    /// not find one.
    static func firstAnswer(
        in places: Places = .shared, _ look: @escaping @Sendable () -> [IPAddressLiteral]
    ) async -> [IPAddressLiteral] {
        let answer = Answer()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                // Cancelled before it began: no thread for it.
                guard answer.wait(continuation) else { return }
                guard places.take() else { return answer.give([]) }
                Thread.detachNewThread {
                    let found = look()
                    places.giveBack()
                    answer.give(found)
                }
            }
        } onCancel: { answer.give([]) }
    }

    /// Bounds the threads, also those that nobody waits for any more: the
    /// system's call cannot be ended.
    final class Places: @unchecked Sendable {
        /// Far more than there are connections at once.
        static let shared = Places(16)

        private let limit: Int
        private let lock = NSLock()
        private var count = 0

        init(_ limit: Int) { self.limit = limit }

        var taken: Int { lock.withLock { count } }

        func take() -> Bool {
            lock.withLock {
                guard count < limit else { return false }
                count += 1
                return true
            }
        }

        func giveBack() { lock.withLock { count -= 1 } }
    }

    /// The first answer counts, whether it comes before the wait or after it.
    private final class Answer: @unchecked Sendable {
        private let lock = NSLock()
        private var value: [IPAddressLiteral]?
        private var waiter: CheckedContinuation<[IPAddressLiteral], Never>?

        func give(_ addresses: [IPAddressLiteral]) {
            let waiter = lock.withLock {
                guard value == nil else { return nil as CheckedContinuation<[IPAddressLiteral], Never>? }
                value = addresses
                defer { self.waiter = nil }
                return self.waiter
            }
            waiter?.resume(returning: addresses)
        }

        /// False when there was an answer already, which the caller now has.
        func wait(_ continuation: CheckedContinuation<[IPAddressLiteral], Never>) -> Bool {
            let value = lock.withLock {
                if value == nil { waiter = continuation }
                return value
            }
            if let value { continuation.resume(returning: value) }
            return value == nil
        }
    }

    private static func resolve(_ host: String) -> [IPAddressLiteral] {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var first: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &first) == 0 else { return [] }
        defer { freeaddrinfo(first) }
        var found: [IPAddressLiteral] = []
        for entry in sequence(first: first, next: { $0?.pointee.ai_next }) {
            guard let entry, let address = entry.pointee.ai_addr else { break }
            var text = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, entry.pointee.ai_addrlen, &text, socklen_t(text.count), nil, 0, NI_NUMERICHOST) == 0,
                  let literal = IPAddressLiteral(rawValue: String(cString: text)), !found.contains(literal) else { continue }
            found.append(literal)
        }
        return found
    }
}
