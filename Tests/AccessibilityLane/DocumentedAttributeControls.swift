#if DEBUG
import ApplicationServices
import Foundation

func axDocumentedAttributeControls() throws {
    let required: [String] = [kAXRoleAttribute, kAXSubroleAttribute, kAXRoleDescriptionAttribute, kAXHelpAttribute, kAXTitleAttribute,
        kAXValueAttribute, kAXValueDescriptionAttribute, kAXMinValueAttribute, kAXMaxValueAttribute, kAXValueIncrementAttribute,
        kAXAllowedValuesAttribute, kAXPlaceholderValueAttribute, kAXOrientationAttribute, kAXDescriptionAttribute, kAXSelectedTextAttribute,
        kAXMenuItemCmdCharAttribute, kAXMenuItemMarkCharAttribute, kAXFilenameAttribute, kAXDocumentAttribute, kAXColumnTitleAttribute,
        kAXURLAttribute, kAXLabelValueAttribute, kAXUnitDescriptionAttribute, kAXMarkerTypeDescriptionAttribute,
        kAXHorizontalUnitDescriptionAttribute, kAXVerticalUnitDescriptionAttribute, kAXTextAttribute, kAXVisibleTextAttribute, kAXIdentifierAttribute]
    guard Set(required) == AXDocumentedAttributes.text else { throw AXObservationFailure.identity }
    let root = AXUIElementCreateSystemWide(), child = AXUIElementCreateApplication(getpid())
    for name in required {
        var operations = AXReadOperations()
        var readNames: [String] = []
        operations.setTimeout = { _, _ in .success }
        operations.names = { _, output in output.pointee = [name, "AXUndocumentedField", kAXGrowAreaAttribute, "AXTextualContext"] as CFArray; return .success }
        operations.value = { _, attribute, output in
            readNames.append(attribute as String)
            if attribute as String == name { output.pointee = "sentinel-documented-text" as CFString; return .success }
            if AXDocumentedAttributes.traversal.contains(attribute as String) { return .noValue }
            return .failure
        }
        let coverage = AXDocumentedCoverage()
        let snapshot = try AXSnapshot.read(root, operations: operations, coverage: coverage)
        guard snapshot.strings == ["sentinel-documented-text"], coverage.excluded == 3,
              readNames == [name, kAXChildrenAttribute, kAXTitleUIElementAttribute] else { throw AXObservationFailure.identity }
        for code in [AXError.failure, .cannotComplete, .illegalArgument, .notImplemented] {
            operations.value = { _, attribute, _ in attribute as String == name ? code : .noValue }
            do { _ = try AXSnapshot.read(root, operations: operations, coverage: coverage); throw AXObservationFailure.identity }
            catch is AXReadFailure {}
        }
        for code in [AXError.noValue, .attributeUnsupported] {
            operations.value = { _, _, _ in code }
            guard try AXSnapshot.read(root, operations: operations).strings.isEmpty else { throw AXObservationFailure.identity }
        }
    }
    var operations = AXReadOperations()
    operations.setTimeout = { _, _ in .success }
    operations.names = { _, output in output.pointee = [] as CFArray; return .success }
    operations.value = { element, name, output in
        if name as String == kAXChildrenAttribute, CFEqual(element, root) { output.pointee = [child] as CFArray; return .success }
        if name as String == kAXTitleUIElementAttribute, CFEqual(element, child) { return .failure }
        return .noValue
    }
    do { _ = try AXSnapshot.read(root, operations: operations); throw AXObservationFailure.identity } catch is AXReadFailure {}
    let probe = AXSnapshot.probeFailureSites(root, operations: operations)
    guard !probe.complete, probe.entries == ["attribute-value:AXError-failure:attribute-kAXTitleUIElementAttribute"] else { throw AXObservationFailure.identity }
    let coverage = AXDocumentedCoverage()
    try coverage.record([kAXTitleAttribute, kAXChildrenAttribute, kAXTitleUIElementAttribute, "AXUndocumentedField", kAXGrowAreaAttribute])
    var report = ""
    coverage.report { caseID, status, reason in report = caseID + ":" + status + ":" + reason }
    guard coverage.excluded == 2, report == "accessibility-coverage:observed:documented-text-attributes-only:advertised-excluded-names-2" else {
        throw AXObservationFailure.identity
    }
    try coverage.record(["AXUndocumentedField"])
    coverage.report { _, _, reason in report = reason }
    guard report == "documented-text-attributes-only:advertised-excluded-names-3", !report.contains("UndocumentedField") else {
        throw AXObservationFailure.identity
    }
    var count = 0
    operations.names = { _, output in output.pointee = ["AXUndocumentedField", kAXGrowAreaAttribute] as CFArray; return .success }
    operations.value = { _, name, _ in
        if !AXDocumentedAttributes.traversal.contains(name as String) { count += 1; return .failure }
        return .noValue
    }
    let excludedProbe = AXSnapshot.probeFailureSites(root, operations: operations)
    guard excludedProbe.complete, excludedProbe.entries.isEmpty, count == 0 else { throw AXObservationFailure.identity }
    try axProbeDepthControls()
}

func axProbeDepthControls() throws {
    let chain = (0..<67).map { AXUIElementCreateApplication(getpid() + Int32($0) + 10) }
    var operations = AXReadOperations(), visited = 0
    operations.setTimeout = { _, _ in .success }
    operations.names = { _, output in visited += 1; output.pointee = [] as CFArray; return .success }
    operations.value = { element, name, output in
        if name as String == kAXChildrenAttribute, let index = chain.firstIndex(where: { CFEqual($0, element) }), index + 1 < chain.count {
            output.pointee = [chain[index + 1]] as CFArray; return .success
        }
        return .noValue
    }
    let bounded = AXSnapshot.probeFailureSites(chain[0], operations: operations)
    guard !bounded.complete, visited == 65 else { throw AXObservationFailure.identity }
}
#endif
