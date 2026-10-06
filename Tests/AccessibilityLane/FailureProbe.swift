#if DEBUG
import ApplicationServices
import Foundation

struct AXFailureSites {
    private(set) var entries: [String] = []
    private(set) var overflow = false
    var complete = true
    var measured = false
    mutating func add(_ failure: AXReadFailure, fromProbe: Bool = false) {
        guard (0...64).contains(failure.depth) else { return }
        let origin = fromProbe && failure.code == "cannotComplete" ? "probe-cannotComplete-50ms:" : ""
        let key = origin + failure.operation.rawValue + ":AXError-" + failure.code + ":attribute-" + failure.attribute
        guard !entries.contains(key) else { return }
        guard entries.count < 8 else { overflow = true; return }
        entries.append(key); entries.sort()
    }
    mutating func merge(_ other: Self) {
        measured = measured || other.measured; complete = complete && other.complete; overflow = overflow || other.overflow
        for key in other.entries where !entries.contains(key) {
            if entries.count < 8 { entries.append(key) } else { overflow = true }
        }
        entries.sort()
    }
    var label: String {
        guard measured else { return "" }
        return ":distinct-read-sites-" + String(entries.count) + ":sites-overflow-" + (overflow ? "yes" : "no")
            + ":probe-complete-" + (complete ? "yes" : "no")
            + entries.enumerated().map { ":site-" + String($0.offset) + ":" + $0.element }.joined()
    }
}

struct AXFailedReadAttempt: Error { let initial: AXReadFailure; let sites: AXFailureSites }

extension AXSnapshot {
    /// The strict read remains authoritative. A diagnostic probe after failure
    /// can collect other sites but can never supply an acceptable snapshot.
    static func measuredRead(_ root: AXUIElement, operations: AXReadOperations = AXReadOperations(),
                             coverage: AXDocumentedCoverage? = nil) throws -> Self {
        do { return try read(root, operations: operations, coverage: coverage) }
        catch let initial as AXReadFailure {
            var sites = probeFailureSites(root, operations: operations)
            sites.add(initial)
            throw AXFailedReadAttempt(initial: initial, sites: sites)
        }
    }

    /// Diagnostic only: depth 0..64, eight retained tuples, two-second budget,
    /// at most 256 elements/attributes per element and 512 API calls.
    static func probeFailureSites(_ root: AXUIElement, operations: AXReadOperations = AXReadOperations(),
                                  now: () -> ContinuousClock.Instant = { .now }) -> AXFailureSites {
        var result = AXFailureSites(); result.measured = true
        let deadline = now().advanced(by: .seconds(2))
        var calls = 0, seen: [AXUIElement] = []
        func budget() -> Bool {
            guard calls < 512, now() < deadline else { result.complete = false; return false }
            calls += 1; return true
        }
        func value(_ element: AXUIElement, _ name: String, depth: Int) -> CFTypeRef? {
            guard budget() else { return nil }
            do { return try attribute(element, name, depth: depth, operations: operations) }
            catch let failure as AXReadFailure {
                result.add(failure, fromProbe: true)
                if name == kAXChildrenAttribute || name == kAXTitleUIElementAttribute { result.complete = false }
                return nil
            }
            catch { result.complete = false; return nil }
        }
        func visit(_ element: AXUIElement, depth: Int) {
            guard !seen.contains(where: { CFEqual($0, element) }) else { return }
            guard depth <= 64 else { result.complete = false; return }
            guard seen.count < 256, budget() else { result.complete = false; return }
            seen.append(element)
            do { _ = try AXReadFailure.check(operations.setTimeout(element, 0.05), operation: .setTimeout, depth: depth) }
            catch let failure as AXReadFailure { result.add(failure, fromProbe: true); result.complete = false }
            catch { result.complete = false }
            guard budget() else { return }
            var names: CFArray?
            let code = operations.names(element, &names)
            do {
                _ = try AXReadFailure.check(code, operation: .attributeNames, depth: depth)
                guard let attributes = names as? [String] else {
                    throw try AXReadFailure(operation: .attributeNames, code: code, depth: depth)
                }
                if attributes.count > 256 { result.complete = false }
                for name in attributes.prefix(256) where AXDocumentedAttributes.text.contains(name) { _ = value(element, name, depth: depth) }
            } catch let failure as AXReadFailure { result.add(failure, fromProbe: true); result.complete = false }
            catch { result.complete = false }
            do {
                if let children = value(element, kAXChildrenAttribute, depth: depth) as? [AXUIElement] {
                    if children.count > 255 { result.complete = false }
                    for child in children.prefix(255) { visit(child, depth: depth + 1) }
                }
                if let label = value(element, kAXTitleUIElementAttribute, depth: depth), CFGetTypeID(label) == AXUIElementGetTypeID() {
                    visit(label as! AXUIElement, depth: depth + 1)
                }
            }
        }
        visit(root, depth: 0)
        return result
    }
}
#endif
