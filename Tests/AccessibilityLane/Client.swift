#if DEBUG
import AppKit
import ApplicationServices
import Darwin
import Foundation
@testable import ZeoVPNBarUI

/// Internal test seam; the client always uses the actual Apple operations.
struct AXReadOperations {
    var setTimeout: (AXUIElement, Float) -> AXError = { AXUIElementSetMessagingTimeout($0, $1) }
    var names: (AXUIElement, UnsafeMutablePointer<CFArray?>) -> AXError = { AXUIElementCopyAttributeNames($0, $1) }
    var value: (AXUIElement, CFString, UnsafeMutablePointer<CFTypeRef?>) -> AXError = { AXUIElementCopyAttributeValue($0, $1, $2) }
}

struct AXSnapshot {
    let strings: [String]
    let elements: Int
    static func attribute(_ element: AXUIElement, _ name: String, depth: Int = 0,
                          operations: AXReadOperations = AXReadOperations()) throws -> CFTypeRef? {
        var value: CFTypeRef?
        let code = operations.value(element, name as CFString, &value)
        guard try AXReadFailure.check(code, operation: .attributeValue, attribute: name, depth: depth) else { return nil }
        return value
    }
    static func read(_ root: AXUIElement, operations: AXReadOperations = AXReadOperations(),
                     coverage: AXDocumentedCoverage? = nil) throws -> Self {
        var strings: [String] = []
        var byteCount = 0
        var seen: [AXUIElement] = []
        let deadline = ContinuousClock.now.advanced(by: .seconds(30))
        func text(_ value: Any, depth: Int = 0) throws {
            guard depth < 16 else { throw AXObservationFailure.limit }
            if let value = value as? String { strings.append(value); byteCount += value.utf8.count }
            else if let value = value as? NSAttributedString { strings.append(value.string); byteCount += value.string.utf8.count }
            else if let values = value as? [Any] { for value in values { try text(value, depth: depth + 1) } }
            else if let values = value as? [String: Any] { for value in values.values { try text(value, depth: depth + 1) } }
            guard strings.count <= 32_768, byteCount <= 1_048_576 else { throw AXObservationFailure.limit }
        }
        func visit(_ element: AXUIElement, depth: Int) throws {
            if seen.contains(where: { CFEqual($0, element) }) { return }
            guard depth <= 64, seen.count < 4096, ContinuousClock.now < deadline else { throw AXObservationFailure.limit }
            seen.append(element)
            _ = try AXReadFailure.check(operations.setTimeout(element, 1), operation: .setTimeout, depth: depth)
            var attributes: CFArray?
            let code = operations.names(element, &attributes)
            _ = try AXReadFailure.check(code, operation: .attributeNames, depth: depth)
            guard let names = attributes as? [String] else {
                throw try AXReadFailure(operation: .attributeNames, code: code, depth: depth)
            }
            try coverage?.record(names)
            // CHANNEL: documented text/potential-text attributes advertised by
            // each node, plus the complete children/title-label traversal.
            for name in names where AXDocumentedAttributes.text.contains(name) {
                if let value = try attribute(element, name, depth: depth, operations: operations) { try text(value) }
            }
            if let children = try attribute(element, kAXChildrenAttribute, depth: depth, operations: operations) as? [AXUIElement] {
                for child in children { try visit(child, depth: depth + 1) }
            }
            if let label = try attribute(element, kAXTitleUIElementAttribute, depth: depth, operations: operations), CFGetTypeID(label) == AXUIElementGetTypeID() {
                try visit(label as! AXUIElement, depth: depth + 1)
            }
        }
        try visit(root, depth: 0)
        return Self(strings: strings, elements: seen.count)
    }
}

func requireFixtureProcess(_ pid: pid_t) throws {
    guard pid > 1, pid != getpid() else { throw AXObservationFailure.identity }
    var own = [CChar](repeating: 0, count: 4096)
    var peer = [CChar](repeating: 0, count: 4096)
    guard proc_pidpath(getpid(), &own, UInt32(own.count)) > 0, proc_pidpath(pid, &peer, UInt32(peer.count)) > 0,
          own == peer else { throw AXObservationFailure.identity }
    var info = proc_bsdinfo()
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size)) == MemoryLayout<proc_bsdinfo>.size,
          info.pbi_uid == getuid(), info.pbi_ruid == getuid() else { throw AXObservationFailure.identity }
}

func runAXClient(hostPID: pid_t, developmentPID: pid_t?) throws {
    guard AXIsProcessTrusted() else {
        axReport("accessibility", "blocked", "grant-accessibility-to-the-launching-terminal-and-rerun")
        throw AXObservationFailure.untrusted
    }
    let coverage = AXDocumentedCoverage()
    defer { coverage.report() }
    let (productionWindow, controlWindow) = try withAXStage(.windows) { () throws -> (AXUIElement, AXUIElement) in
        try requireFixtureProcess(hostPID)
        let host = AXUIElementCreateApplication(hostPID)
        guard AXUIElementSetMessagingTimeout(host, 1) == .success else { throw AXObservationFailure.unavailable }
        return try awaitAXObservation(timeoutFailure: .unavailable) { () throws -> (AXUIElement, AXUIElement)? in
            let windows = try AXSnapshot.attribute(host, kAXWindowsAttribute) as? [AXUIElement] ?? []
            let titles = try windows.map { try AXSnapshot.attribute($0, kAXTitleAttribute) as? String }
            guard let indices = axFixtureWindowIndices(titles) else { return nil }
            return (windows[indices.production], windows[indices.control])
        }
    }
    func awaitText(_ root: AXUIElement, production: Bool) throws -> AXSnapshot {
        if production {
            return try awaitAXProductionText(read: { try AXSnapshot.measuredRead(root, coverage: coverage) }, strings: { $0.strings }, elements: { $0.elements })
        }
        return try awaitAXObservation(timeoutFailure: .missingExpectedText) {
            let snapshot = try AXSnapshot.read(root, coverage: coverage)
            if !AXFixtures.rawValues.allSatisfy({ raw in snapshot.strings.contains(where: { $0.contains(raw) }) }) {
                throw AXObservationFailure.missingExpectedText
            }
            return snapshot
        }
    }
    _ = try withAXStage(.productionText) { try awaitText(productionWindow, production: true) }
    let control = try withAXStage(.controlText) { try awaitText(controlWindow, production: false) }
    try withAXStage(.controlSafety) {
        do { try AXTextPolicy.requireSafe(control.strings); throw AXObservationFailure.unavailable }
        catch AXObservationFailure.unsafeText {}
    }
    axReport("hosted-accessibility", "pass", "production-attribute-text-sanitized-unfiltered-ax-control-rejected")
    try withAXStage(.editorTabs) {
        let host = AXUIElementCreateApplication(hostPID)
        func check(_ title: String?, _ require: ([String]) throws -> Void) throws {
            try awaitAXObservation(timeoutFailure: .missingExpectedText) { () throws -> Void? in
                let windows = try AXSnapshot.attribute(host, kAXWindowsAttribute) as? [AXUIElement] ?? []
                guard let window = try windows.first(where: {
                    try AXSnapshot.attribute($0, kAXTitleAttribute) as? String == title
                }) else { return nil }
                try require(try AXSnapshot.read(window, coverage: coverage).strings)
                return ()
            }
        }
        for tab in ProfileEditorTab.allCases {
            try check(AXFixtures.editorTitles[tab]) { try AXFixtures.requireEditor($0, tab: tab) }
        }
        try check(AXFixtures.certificateEditorTitle, AXFixtures.requireCertificate)
    }
    axReport("editor-tabs", "pass", "tabs-server-rows-move-remove-pin-and-certificate-controls-named")
    if let developmentPID {
        try withAXStage(.developmentApp) {
            guard developmentPID != hostPID, let app = NSRunningApplication(processIdentifier: developmentPID),
                  app.bundleIdentifier == "io.github.vtmocanu.zeo-vpn-bar", let bundle = app.bundleURL,
                  bundle.pathExtension == "app", bundle.deletingLastPathComponent().lastPathComponent == "Development" else {
                throw AXObservationFailure.identity
            }
            let snapshot = try AXSnapshot.read(AXUIElementCreateApplication(developmentPID), coverage: coverage)
            guard snapshot.elements > 1, !snapshot.strings.isEmpty else { throw AXObservationFailure.unavailable }
            // Never print the running app's names, profiles, values or tree.
            axReport("development-app-reachability", "pass", "external-ax-tree-readable-content-not-recorded")
        }
    } else { axReport("development-app-reachability", "blocked", "running-development-app-pid-required") }
    axReport("combining-mark-overdraw", "pending", "visually-review-the-fixture-neighbour-rows")
}
#endif
