import VPNCore
import EngineRunnerProtocol

/// A single library-thread owner. The request never crosses a callback as a
/// copyable payload; the context retains this holder until vpninfo is freed.
final class RunnerSecretHandoff {
    let request: AuthStartRequest

    init(_ request: consuming AuthStartRequest) {
        self.request = request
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
