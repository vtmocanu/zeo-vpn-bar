#if DEBUG
import ApplicationServices
import Foundation

/// SDK HIServices/Headers/AXAttributeConstants.h line ranges beside each entry.
/// Role-dependent/collection fields are retained because they may contain text.
enum AXDocumentedAttributes {
    static let text: Set<String> = [
        kAXRoleAttribute,                    // 187-210: CFString, including custom roles.
        kAXSubroleAttribute,                 // 214-243: CFString, including custom subroles.
        kAXRoleDescriptionAttribute,         // 247-273: human-readable CFString.
        kAXHelpAttribute,                    // 276-289: human-readable CFString.
        kAXTitleAttribute,                   // 292-308: human-readable CFString.
        kAXValueAttribute,                   // 314-342: role-dependent, including text fields.
        kAXValueDescriptionAttribute,        // 346-363: human-readable CFString.
        kAXMinValueAttribute,                // 367-381: same type as value.
        kAXMaxValueAttribute,                // 385-399: same type as value.
        kAXValueIncrementAttribute,          // 403-417: same type as value.
        kAXAllowedValuesAttribute,           // 420-431: collection of value's type.
        kAXPlaceholderValueAttribute,        // 434-445: CFString.
        kAXOrientationAttribute,             // 645-659: named orientation values.
        kAXDescriptionAttribute,             // 663-679: human-readable CFString.
        kAXSelectedTextAttribute,            // 684-694: selected CFString.
        kAXMenuItemCmdCharAttribute,          // 984: command-character declaration.
        kAXMenuItemMarkCharAttribute,         // 988: mark-character declaration.
        kAXFilenameAttribute,                // 1035: filename declaration.
        kAXDocumentAttribute,                // 1040: document declaration.
        kAXColumnTitleAttribute,             // 1186-1188: column-title declaration.
        kAXURLAttribute,                     // 1192-1199: CFURL; collect only any string/attributed-string representation returned.
        kAXLabelValueAttribute,              // 1202: accessible-label declaration.
        kAXUnitDescriptionAttribute,         // 1250: ruler unit-description declaration.
        kAXMarkerTypeDescriptionAttribute,   // 1252: ruler marker-description declaration.
        kAXHorizontalUnitDescriptionAttribute, // 1286: unit-description declaration.
        kAXVerticalUnitDescriptionAttribute, // 1287: unit-description declaration.
        kAXTextAttribute,                    // 1291: legacy text declaration.
        kAXVisibleTextAttribute,             // 1292: legacy visible-text declaration.
        kAXIdentifierAttribute,              // 1297: element-identification declaration.
    ]
    static let traversal: Set<String> = [kAXChildrenAttribute, kAXTitleUIElementAttribute] // 515-532; 1031.
}

/// Count advertised excluded names, including repeated names on other nodes
/// or attempts. No excluded name or value is retained or emitted.
final class AXDocumentedCoverage {
    private(set) var excluded = 0
    func record(_ names: [String]) throws {
        let count = names.filter { !AXDocumentedAttributes.text.contains($0) && !AXDocumentedAttributes.traversal.contains($0) }.count
        guard count <= Int.max - excluded else { throw AXObservationFailure.limit }
        excluded += count
    }
    var label: String { "documented-text-attributes-only:advertised-excluded-names-" + String(excluded) }
    func report(_ emit: (String, String, String) -> Void = axReport) { emit("accessibility-coverage", "observed", label) }
}
#endif
