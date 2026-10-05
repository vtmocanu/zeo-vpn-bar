#if DEBUG
import AppKit
import ApplicationServices
import Darwin
import Foundation

struct AXSnapshot {
    let strings: [String]
    let elements: Int
    static func attribute(_ element: AXUIElement, _ name: String) throws -> CFTypeRef? {
        var value: CFTypeRef?
        let code = AXUIElementCopyAttributeValue(element, name as CFString, &value)
        if code == .noValue || code == .attributeUnsupported { return nil }
        guard code == .success else { throw AXObservationFailure.unavailable }
        return value
    }
    static func read(_ root: AXUIElement) throws -> Self {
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
            guard AXUIElementSetMessagingTimeout(element, 1) == .success else { throw AXObservationFailure.unavailable }
            var attributes: CFArray?
            guard AXUIElementCopyAttributeNames(element, &attributes) == .success, let names = attributes as? [String] else {
                throw AXObservationFailure.unavailable
            }
            // CHANNEL: every string/attributed-string/collection value of
            // every AX attribute on the window and its child descendants.
            // Parent/application links are not followed into other windows.
            for name in names {
                if let value = try attribute(element, name) { try text(value) }
            }
            if let children = try attribute(element, kAXChildrenAttribute) as? [AXUIElement] {
                for child in children { try visit(child, depth: depth + 1) }
            }
            if let label = try attribute(element, kAXTitleUIElementAttribute), CFGetTypeID(label) == AXUIElementGetTypeID() {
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
    try requireFixtureProcess(hostPID)
    let host = AXUIElementCreateApplication(hostPID)
    guard AXUIElementSetMessagingTimeout(host, 1) == .success else {
        throw AXObservationFailure.unavailable
    }
    var windows: [AXUIElement] = []
    let deadline = ContinuousClock.now.advanced(by: .seconds(30))
    repeat {
        do { windows = try AXSnapshot.attribute(host, kAXWindowsAttribute) as? [AXUIElement] ?? [] }
        catch AXObservationFailure.unavailable { Thread.sleep(forTimeInterval: 0.1); continue }
        let titles = try windows.compactMap { try AXSnapshot.attribute($0, kAXTitleAttribute) as? String }
        if titles.contains(AXFixtures.productionTitle) && titles.contains(AXFixtures.controlTitle) { break }
        Thread.sleep(forTimeInterval: 0.1)
    } while ContinuousClock.now < deadline
    func window(_ title: String) throws -> AXUIElement {
        let matches = try windows.filter { try AXSnapshot.attribute($0, kAXTitleAttribute) as? String == title }
        guard matches.count == 1 else { throw AXObservationFailure.unavailable }
        return matches[0]
    }
    func awaitText(_ root: AXUIElement, production: Bool) throws -> AXSnapshot {
        repeat {
            do {
                let snapshot = try AXSnapshot.read(root)
                if production { try AXTextPolicy.requireProduction(snapshot.strings) }
                else if !AXFixtures.rawValues.allSatisfy({ raw in snapshot.strings.contains(where: { $0.contains(raw) }) }) {
                    throw AXObservationFailure.missingExpectedText
                }
                return snapshot
            } catch AXObservationFailure.missingExpectedText {}
            catch AXObservationFailure.unavailable {}
            Thread.sleep(forTimeInterval: 0.1)
        } while ContinuousClock.now < deadline
        throw AXObservationFailure.missingExpectedText
    }
    _ = try awaitText(window(AXFixtures.productionTitle), production: true)
    let control = try awaitText(window(AXFixtures.controlTitle), production: false)
    do { try AXTextPolicy.requireSafe(control.strings); throw AXObservationFailure.unavailable }
    catch AXObservationFailure.unsafeText {}
    axReport("hosted-accessibility", "pass", "production-attribute-text-sanitized-unfiltered-ax-control-rejected")
    if let developmentPID {
        guard developmentPID != hostPID, let app = NSRunningApplication(processIdentifier: developmentPID),
              app.bundleIdentifier == "io.github.vtmocanu.zeo-vpn-bar", let bundle = app.bundleURL,
              bundle.pathExtension == "app", bundle.deletingLastPathComponent().lastPathComponent == "Development" else {
            throw AXObservationFailure.identity
        }
        let snapshot = try AXSnapshot.read(AXUIElementCreateApplication(developmentPID))
        guard snapshot.elements > 1, !snapshot.strings.isEmpty else { throw AXObservationFailure.unavailable }
        // Never print the running app's names, profiles, values or tree.
        axReport("development-app-reachability", "pass", "external-ax-tree-readable-content-not-recorded")
    } else { axReport("development-app-reachability", "blocked", "running-development-app-pid-required") }
    axReport("combining-mark-overdraw", "pending", "visually-review-the-fixture-neighbour-rows")
}
#endif
