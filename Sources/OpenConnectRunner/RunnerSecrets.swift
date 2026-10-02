import VPNCore
import EngineRunnerProtocol
import Foundation

/// A single library-thread owner. The request never crosses a callback as a
/// copyable payload; the context retains this holder until vpninfo is freed.
final class RunnerSecretHandoff: @unchecked Sendable {
    let request: AuthStartRequest
    private let lock = NSLock()
    private var response: ChallengeResponse?
    // Written and read only by the library thread, including its callbacks.
    private var redactionValues: [RunnerSecretCell] = []

    init(_ request: consuming AuthStartRequest) {
        self.request = request
    }

    func put(_ value: consuming ChallengeResponse) {
        lock.lock()
        defer { lock.unlock() }
        response = consume value
    }

    func takeResponse() -> ChallengeResponse? {
        lock.lock()
        defer { lock.unlock() }
        return response.take()
    }

    func retainForRedaction(_ bytes: UnsafeRawBufferPointer) throws {
        // At most sixteen rounds of sixteen answers and sixteen hidden values,
        // plus initial credentials and cookie. Byte allocations never grow.
        guard redactionValues.count < 517 else { throw RunnerProtocolError.limitExceeded }
        if !bytes.isEmpty { redactionValues.append(try RunnerSecretCell(copying: bytes)) }
    }

    func secretLength(at offset: Int, in bytes: UnsafeRawBufferPointer) -> Int {
        var longest = 0
        for cell in redactionValues {
            cell.bytes.withUnsafeBytes { secret in
                guard !secret.isEmpty, secret.count <= bytes.count - offset else { return }
                if memcmp(bytes.baseAddress! + offset, secret.baseAddress!, secret.count) == 0 {
                    longest = max(longest, secret.count)
                }
            }
        }
        return longest
    }
}

/// Fixed, wipeable storage for the C string view required by the library.
final class RunnerSecretCell {
    let bytes: SecretBytes

    init(copying source: UnsafeRawBufferPointer) throws {
        var builder = try SecretBytesBuilder(capacity: source.count)
        try builder.append(contentsOf: source)
        bytes = builder.finish()
    }
}
