#if DEBUG
import ApplicationServices
import Foundation

enum AXReadOperation: String { case setTimeout = "set-timeout", attributeNames = "attribute-names", attributeValue = "attribute-value" }

/// No element or attribute value is retained. Only fixed read-attribute labels
/// are emitted; every other advertised name is nonstandard.
struct AXReadFailure: Error {
    let operation: AXReadOperation
    let code: String
    let attribute: String
    let depth: Int

    static let attributeLabels: [String: String] = [
        kAXRoleAttribute: "kAXRoleAttribute",
        kAXSubroleAttribute: "kAXSubroleAttribute",
        kAXRoleDescriptionAttribute: "kAXRoleDescriptionAttribute",
        kAXHelpAttribute: "kAXHelpAttribute",
        kAXTitleAttribute: "kAXTitleAttribute",
        kAXValueAttribute: "kAXValueAttribute",
        kAXValueDescriptionAttribute: "kAXValueDescriptionAttribute",
        kAXMinValueAttribute: "kAXMinValueAttribute",
        kAXMaxValueAttribute: "kAXMaxValueAttribute",
        kAXValueIncrementAttribute: "kAXValueIncrementAttribute",
        kAXAllowedValuesAttribute: "kAXAllowedValuesAttribute",
        kAXPlaceholderValueAttribute: "kAXPlaceholderValueAttribute",
        kAXOrientationAttribute: "kAXOrientationAttribute",
        kAXDescriptionAttribute: "kAXDescriptionAttribute",
        kAXSelectedTextAttribute: "kAXSelectedTextAttribute",
        kAXMenuItemCmdCharAttribute: "kAXMenuItemCmdCharAttribute",
        kAXMenuItemMarkCharAttribute: "kAXMenuItemMarkCharAttribute",
        kAXFilenameAttribute: "kAXFilenameAttribute",
        kAXDocumentAttribute: "kAXDocumentAttribute",
        kAXColumnTitleAttribute: "kAXColumnTitleAttribute",
        kAXURLAttribute: "kAXURLAttribute",
        kAXLabelValueAttribute: "kAXLabelValueAttribute",
        kAXUnitDescriptionAttribute: "kAXUnitDescriptionAttribute",
        kAXMarkerTypeDescriptionAttribute: "kAXMarkerTypeDescriptionAttribute",
        kAXHorizontalUnitDescriptionAttribute: "kAXHorizontalUnitDescriptionAttribute",
        kAXVerticalUnitDescriptionAttribute: "kAXVerticalUnitDescriptionAttribute",
        kAXTextAttribute: "kAXTextAttribute",
        kAXVisibleTextAttribute: "kAXVisibleTextAttribute",
        kAXIdentifierAttribute: "kAXIdentifierAttribute",
        kAXChildrenAttribute: "kAXChildrenAttribute",
        kAXTitleUIElementAttribute: "kAXTitleUIElementAttribute",
        kAXWindowsAttribute: "kAXWindowsAttribute",
    ]

    static func errorName(_ code: AXError) -> String {
        switch code {
        case .success: "success"
        case .failure: "failure"
        case .illegalArgument: "illegalArgument"
        case .invalidUIElement: "invalidUIElement"
        case .invalidUIElementObserver: "invalidUIElementObserver"
        case .cannotComplete: "cannotComplete"
        case .attributeUnsupported: "attributeUnsupported"
        case .actionUnsupported: "actionUnsupported"
        case .notificationUnsupported: "notificationUnsupported"
        case .notImplemented: "notImplemented"
        case .notificationAlreadyRegistered: "notificationAlreadyRegistered"
        case .notificationNotRegistered: "notificationNotRegistered"
        case .apiDisabled: "apiDisabled"
        case .noValue: "noValue"
        case .parameterizedAttributeUnsupported: "parameterizedAttributeUnsupported"
        case .notEnoughPrecision: "notEnoughPrecision"
        @unknown default: "other"
        }
    }

    static func attributeLabel(_ name: String) -> String {
        attributeLabels[name] ?? "nonstandard"
    }

    init(operation: AXReadOperation, code: AXError, attribute: String? = nil, depth: Int) throws {
        guard (0...64).contains(depth) else { throw AXObservationFailure.limit }
        self.operation = operation; self.code = Self.errorName(code); self.depth = depth
        self.attribute = attribute.map(Self.attributeLabel) ?? "none"
    }

    /// Return false only for the same two absent-value results accepted before
    /// instrumentation. Every other unsuccessful call still aborts the snapshot.
    static func check(_ code: AXError, operation: AXReadOperation, attribute: String? = nil, depth: Int) throws -> Bool {
        if code == .success { return true }
        if operation == .attributeValue && (code == .noValue || code == .attributeUnsupported) { return false }
        throw try AXReadFailure(operation: operation, code: code, attribute: attribute, depth: depth)
    }

    var label: String {
        "last-read-operation-" + operation.rawValue + ":AXError-" + code + ":attribute-" + attribute + ":depth-" + String(depth)
    }
}

struct AXReadHistory {
    private(set) var count = 0
    private(set) var sameReportedSite = true
    private(set) var last: AXReadFailure?
    private var firstLabel: String?
    private(set) var sites = AXFailureSites()
    mutating func record(_ failure: AXReadFailure) throws {
        guard count < 4096 else { throw AXObservationFailure.limit }
        if let firstLabel { sameReportedSite = sameReportedSite && firstLabel == failure.label }
        else { firstLabel = failure.label }
        last = failure; count += 1
    }
    mutating func record(_ attempt: AXFailedReadAttempt) throws {
        try record(attempt.initial)
        sites.merge(attempt.sites)
    }
}

struct AXUnobservedProductionRead: Error {
    let lastFailure: AXReadFailure
    let failedReads: Int
    let sameReportedSite: Bool
    var sites = AXFailureSites()
    var label: String {
        "read-failures-" + String(failedReads) + ":same-reported-site-" + (sameReportedSite ? "yes" : "no") + ":" + lastFailure.label
            + sites.label
    }
}

func axReadFailureControls() throws {
    try axFailureProbeControls()
    try axReadCallSiteControls()
    let codes: [(AXError, String)] = [(.success, "success"), (.failure, "failure"), (.illegalArgument, "illegalArgument"),
        (.invalidUIElement, "invalidUIElement"), (.invalidUIElementObserver, "invalidUIElementObserver"),
        (.cannotComplete, "cannotComplete"), (.attributeUnsupported, "attributeUnsupported"), (.actionUnsupported, "actionUnsupported"),
        (.notificationUnsupported, "notificationUnsupported"), (.notImplemented, "notImplemented"),
        (.notificationAlreadyRegistered, "notificationAlreadyRegistered"), (.notificationNotRegistered, "notificationNotRegistered"),
        (.apiDisabled, "apiDisabled"), (.noValue, "noValue"), (.parameterizedAttributeUnsupported, "parameterizedAttributeUnsupported"),
        (.notEnoughPrecision, "notEnoughPrecision"), (unsafeBitCast(Int32(1), to: AXError.self), "other")]
    let operations: [(AXReadOperation, String)] = [(.setTimeout, "set-timeout"), (.attributeNames, "attribute-names"), (.attributeValue, "attribute-value")]
    for (code, name) in codes {
        guard AXReadFailure.errorName(code) == name else { throw AXObservationFailure.identity }
        for (operation, label) in operations {
            do {
                let accepted = try AXReadFailure.check(code, operation: operation, attribute: kAXTitleAttribute, depth: 2)
                guard code == .success ? accepted : operation == .attributeValue && !accepted
                    && (code == .noValue || code == .attributeUnsupported) else { throw AXObservationFailure.identity }
            } catch let failure as AXReadFailure {
                guard code != .success, !(operation == .attributeValue && (code == .noValue || code == .attributeUnsupported)),
                      failure.label == "last-read-operation-" + label + ":AXError-" + name + ":attribute-kAXTitleAttribute:depth-2" else {
                    throw AXObservationFailure.identity
                }
            }
        }
    }
    guard Set(AXReadFailure.attributeLabels.keys) == AXDocumentedAttributes.text
        .union(AXDocumentedAttributes.traversal).union([kAXWindowsAttribute]) else { throw AXObservationFailure.identity }
    for attribute in AXReadFailure.attributeLabels.keys {
        let failure = try AXReadFailure(operation: .attributeValue, code: .failure, attribute: attribute, depth: 64)
        // SDK line 1188 spells this value AXColumnTitles (plural), while
        // the constant is kAXColumnTitleAttribute (singular).
        let expected = attribute == kAXColumnTitleAttribute ? "kAXColumnTitleAttribute" : "k" + attribute + "Attribute"
        guard failure.attribute == expected, failure.depth == 64 else { throw AXObservationFailure.identity }
    }
    let hidden = try AXReadFailure(operation: .attributeValue, code: .failure, attribute: "sentinel-private-attribute", depth: 0)
    guard hidden.attribute == "nonstandard", !hidden.label.contains("sentinel"),
          try AXReadFailure(operation: .setTimeout, code: .failure, depth: 0).attribute == "none" else { throw AXObservationFailure.identity }
    for depth in [-1, 65] {
        do { _ = try AXReadFailure(operation: .attributeValue, code: .failure, depth: depth); throw AXObservationFailure.identity }
        catch AXObservationFailure.limit {}
    }
    let first = try AXReadFailure(operation: .attributeValue, code: .failure, attribute: kAXTitleAttribute, depth: 2)
    let different = try AXReadFailure(operation: .attributeNames, code: .cannotComplete, depth: 4)
    let variants = [first, different,
        try AXReadFailure(operation: .attributeNames, code: .failure, attribute: kAXTitleAttribute, depth: 2),
        try AXReadFailure(operation: .attributeValue, code: .cannotComplete, attribute: kAXTitleAttribute, depth: 2),
        try AXReadFailure(operation: .attributeValue, code: .failure, attribute: kAXHelpAttribute, depth: 2),
        try AXReadFailure(operation: .attributeValue, code: .failure, attribute: kAXTitleAttribute, depth: 3)]
    for (index, variant) in variants.enumerated() {
        let stable = index == 0
        var time = ContinuousClock.now, reads = 0
        do {
            let _: [String] = try withAXStage(.productionText) {
                try awaitAXProductionText(timeout: .seconds(3), now: { time },
                    pause: { time = time.advanced(by: .seconds(1)) }, read: { () throws -> [String] in
                        reads += 1
                        throw reads == 2 ? variant : first
                    }, strings: { $0 }, elements: { _ in 3 })
            }
            throw AXObservationFailure.identity
        } catch let failure as AXStageFailure {
            let expected = "production-text:AXObservationFailure.missingExpectedText:required-indices-unobserved:read-failures-3:same-reported-site-"
                + (stable ? "yes" : "no") + ":last-read-operation-attribute-value:AXError-failure:attribute-kAXTitleAttribute:depth-2"
            guard failure.unobservedRead?.failedReads == 3, reads == 3,
                  failure.unobservedRead?.sameReportedSite == stable, axFailureReason(failure) == expected else { throw AXObservationFailure.identity }
        }
    }
    var history = AXReadHistory()
    for _ in 0..<4096 { try history.record(first) }
    do { try history.record(first); throw AXObservationFailure.identity } catch AXObservationFailure.limit {}
    var attempts = 0
    let value: Int = try awaitAXObservation(timeoutFailure: .missingExpectedText, pause: {}) {
        attempts += 1
        if attempts == 1 { throw first }
        return 7
    }
    guard value == 7, attempts == 2 else { throw AXObservationFailure.identity }
}

func axReadCallSiteControls() throws {
    let root = AXUIElementCreateSystemWide()
    let child = AXUIElementCreateApplication(getpid())
    for mode in 0...4 {
        var operations = AXReadOperations()
        operations.setTimeout = { _ , _ in mode == 0 ? .illegalArgument : .success }
        operations.names = { _, output in
            if mode == 1 { return .cannotComplete }
            output.pointee = (mode == 2 ? [kAXHelpAttribute] : []) as CFArray
            return .success
        }
        operations.value = { element, name, output in
            if mode == 2 { return .failure }
            if name as String == kAXChildrenAttribute {
                if mode == 3 {
                    if CFEqual(element, root) { output.pointee = [child] as CFArray; return .success }
                    return .notImplemented
                }
                return .noValue
            }
            return .parameterizedAttributeUnsupported
        }
        do { _ = try AXSnapshot.read(root, operations: operations); throw AXObservationFailure.identity }
        catch let failure as AXReadFailure {
            let expected = [
                "last-read-operation-set-timeout:AXError-illegalArgument:attribute-none:depth-0",
                "last-read-operation-attribute-names:AXError-cannotComplete:attribute-none:depth-0",
                "last-read-operation-attribute-value:AXError-failure:attribute-kAXHelpAttribute:depth-0",
                "last-read-operation-attribute-value:AXError-notImplemented:attribute-kAXChildrenAttribute:depth-1",
                "last-read-operation-attribute-value:AXError-parameterizedAttributeUnsupported:attribute-kAXTitleUIElementAttribute:depth-0",
            ]
            guard failure.label == expected[mode] else { throw AXObservationFailure.identity }
        }
    }
}
#endif
