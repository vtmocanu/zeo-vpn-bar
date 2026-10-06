#if DEBUG
import ApplicationServices
import Foundation

func axFailureProbeControls() throws {
    for length in [1, 48] {
        let name = "AX" + String(repeating: "Z", count: length)
        guard AXReadFailure.attributeLabel(name) == "nonstandard" else { throw AXObservationFailure.identity }
    }
    for name in ["AX", "AX" + String(repeating: "Z", count: 49), "BXName", "AYName", "axName", "AXName0", "AXName\n", "AXName-Value", "AX\u{00E9}"] {
        guard AXReadFailure.attributeLabel(name) == "nonstandard" else { throw AXObservationFailure.identity }
    }
    let root = AXUIElementCreateSystemWide(), child = AXUIElementCreateApplication(getpid())
    let grandchild = AXUIElementCreateApplication(getpid() + 1)
    var operations = AXReadOperations()
    var grandchildReads = 0
    operations.setTimeout = { _, _ in .success }
    operations.names = { element, output in
        if CFEqual(element, grandchild) { grandchildReads += 1 }
        output.pointee = [kAXTitleAttribute, kAXHelpAttribute, kAXDescriptionAttribute] as CFArray
        return .success
    }
    operations.value = { element, name, output in
        if name as String == kAXChildrenAttribute {
            if CFEqual(element, root) { output.pointee = [child] as CFArray }
            else { output.pointee = [grandchild] as CFArray }
            return .success
        }
        if name as String == kAXTitleUIElementAttribute { return .noValue }
        if name as String == kAXDescriptionAttribute { output.pointee = "sentinel-successful-value" as CFString; return .success }
        return name as String == kAXTitleAttribute ? .failure : .cannotComplete
    }
    let probe = AXSnapshot.probeFailureSites(root, operations: operations)
    let alpha = "attribute-value:AXError-failure:attribute-kAXTitleAttribute"
    let beta = "probe-cannotComplete-50ms:attribute-value:AXError-cannotComplete:attribute-kAXHelpAttribute"
    guard probe.entries == [alpha, beta], probe.complete, !probe.overflow, grandchildReads == 1,
          !probe.label.contains("sentinel"), !probe.label.contains("kAXDescriptionAttribute") else { throw AXObservationFailure.identity }
    var strictSite = AXFailureSites()
    strictSite.add(try AXReadFailure(operation: .attributeValue, code: .cannotComplete, attribute: kAXHelpAttribute, depth: 0))
    guard strictSite.entries == ["attribute-value:AXError-cannotComplete:attribute-kAXHelpAttribute"] else { throw AXObservationFailure.identity }
    // A diagnostic probe cannot turn the failed strict read into a snapshot.
    do { _ = try AXSnapshot.measuredRead(root, operations: operations); throw AXObservationFailure.identity }
    catch let failed as AXFailedReadAttempt {
        guard failed.initial.attribute == "kAXTitleAttribute", failed.sites.entries == probe.entries else { throw AXObservationFailure.identity }
    }
    var expanded = AXFailureSites(); expanded.measured = true
    for attribute in [kAXTitleAttribute, kAXValueAttribute, kAXDescriptionAttribute, kAXHelpAttribute,
                      kAXRoleAttribute, kAXSubroleAttribute, kAXRoleDescriptionAttribute, kAXDocumentAttribute, kAXURLAttribute] {
        expanded.add(try AXReadFailure(operation: .attributeValue, code: .failure, attribute: attribute, depth: 0))
    }
    guard expanded.entries.count == 8, expanded.overflow, expanded.label.contains("sites-overflow-yes") else { throw AXObservationFailure.identity }
    var merged = AXFailureSites(); merged.merge(probe); merged.merge(expanded); merged.merge(probe)
    guard merged.entries.count == 8, merged.overflow, merged.entries == merged.entries.sorted() else { throw AXObservationFailure.identity }
    var time = ContinuousClock.now
    var shortOperations = operations
    shortOperations.names = { _, output in
        output.pointee = [kAXTitleAttribute] as CFArray
        time = time.advanced(by: .seconds(3))
        return .success
    }
    let partial = AXSnapshot.probeFailureSites(root, operations: shortOperations, now: { time })
    guard !partial.complete, partial.label.contains("probe-complete-no") else { throw AXObservationFailure.identity }
    var count = 0
    var manyOperations = operations
    manyOperations.names = { _, output in output.pointee = Array(repeating: kAXTitleAttribute, count: 600) as CFArray; return .success }
    manyOperations.value = { _, _, _ in count += 1; return .failure }
    let bounded = AXSnapshot.probeFailureSites(root, operations: manyOperations)
    guard !bounded.complete, count <= 258 else { throw AXObservationFailure.identity }
    var reads = 0
    do {
        let _: [String] = try withAXStage(.productionText) {
            try awaitAXProductionText(timeout: .seconds(3), now: { time }, pause: { time = time.advanced(by: .seconds(1)) },
                read: { () throws -> [String] in
                    reads += 1
                    throw AXFailedReadAttempt(initial: try AXReadFailure(operation: .attributeValue, code: .failure,
                        attribute: kAXTitleAttribute, depth: 0), sites: probe)
                }, strings: { $0 }, elements: { _ in 3 })
        }
        throw AXObservationFailure.identity
    } catch let failure as AXStageFailure {
        guard reads == 3, failure.unobservedRead?.sites.entries == probe.entries,
              axFailureReason(failure).contains("distinct-read-sites-2"), axFailureReason(failure).contains(alpha),
              axFailureReason(failure).contains(beta) else { throw AXObservationFailure.identity }
    }
}
#endif
