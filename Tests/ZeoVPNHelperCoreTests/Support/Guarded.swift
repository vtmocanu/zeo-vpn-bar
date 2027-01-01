import Foundation

/// A field of a test double that a test may change while another thread uses the
/// double. It has a lock of its own, so it can be read inside the double's. One
/// access, also a change in place, is one step; two accesses are two.
@propertyWrapper
final class Guarded<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value

    init(wrappedValue: Value) { stored = wrappedValue }

    var wrappedValue: Value {
        get { lock.withLock { stored } }
        _modify {
            lock.lock()
            defer { lock.unlock() }
            yield &stored
        }
    }
}
