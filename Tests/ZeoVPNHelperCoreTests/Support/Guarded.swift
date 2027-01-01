import Foundation

/// A field of a test double that a test may change while another thread uses the
/// double. It has a lock of its own, so it can be read inside the double's. One
/// access is one step; two accesses are two, and `update` makes them one.
///
/// Fields that belong together are still set inside the double's own lock. A
/// change in place must not read the same field.
@propertyWrapper
final class Guarded<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value

    init(wrappedValue: Value) { stored = wrappedValue }

    var wrappedValue: Value {
        get { lock.withLock { stored } }
        // The old value goes after the unlock: its end may use the field.
        set { _ = replace(with: newValue) }
        _modify {
            lock.lock()
            defer { lock.unlock() }
            yield &stored
        }
    }

    var projectedValue: Guarded<Value> { self }

    func update<Result>(_ body: (inout Value) -> Result) -> Result { lock.withLock { body(&stored) } }

    /// What is there, once.
    func take<Wrapped>() -> Wrapped? where Value == Wrapped? { update { $0.take() } }

    private func replace(with value: Value) -> Value {
        update { stored in
            let old = stored
            stored = value
            return old
        }
    }
}
