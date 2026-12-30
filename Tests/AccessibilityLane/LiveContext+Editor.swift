#if DEBUG
import AppKit
import ApplicationServices

extension LiveContext {
    /// Chooses an item of a pop-up button.
    func choose(_ item: String, from picker: AXUIElement, _ reason: StaticString) throws {
        try press(picker, reason)
        let found = try clock.wait(5, reason) { try find(kAXMenuItemRole, item, in: picker) }
        try press(found, reason)
        _ = try clock.wait(5, reason) { string(picker, kAXValueAttribute) == item ? true : nil }
    }

    /// The element that has the keyboard focus in the app.
    func focused() -> AXUIElement? {
        guard let focused = value(app, kAXFocusedUIElementAttribute), CFGetTypeID(focused) == AXUIElementGetTypeID() else { return nil }
        return (focused as! AXUIElement)
    }

    /// Whether an element is this one or somewhere inside it. No when unsure.
    func isInside(_ element: AXUIElement, _ root: AXUIElement) -> Bool {
        var current = element
        for _ in 0..<40 {
            if CFEqual(current, root) { return true }
            guard let parent = value(current, kAXParentAttribute), CFGetTypeID(parent) == AXUIElementGetTypeID() else { return false }
            current = parent as! AXUIElement
        }
        return false
    }

    /// One click with the real pointer, which then goes back to where it was.
    /// For the menu bar icon, where macOS 27 accepts an accessibility press but
    /// opens nothing. Right before the click it asks `ready`.
    func click(at point: CGPoint, if ready: () throws -> Bool) throws {
        guard let before = CGEvent(source: nil)?.location,
              let down = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: point, mouseButton: .left),
              let up = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: point, mouseButton: .left)
        else { throw LiveStop.blocked("click-unavailable") }
        guard try ready() else { throw LiveStop.blocked("click-target-covered") }
        // Asking can take a while. This also stops for input by a person; from
        // here on nothing stops half-way.
        try clock.check()
        guard !CGEventSource.buttonState(.combinedSessionState, button: .left) else { throw LiveStop.blocked("mouse-in-use") }
        down.post(tap: .cghidEventTap)
        Thread.sleep(forTimeInterval: 0.06)
        up.post(tap: .cghidEventTap)
        clock.sentInput()
        Thread.sleep(forTimeInterval: 0.06)
        CGWarpMouseCursorPosition(before)
    }

    /// Drags with the real pointer inside one sheet of the app, which must
    /// stay in front and on top the whole way. Only in the rehearsal: nothing
    /// can promise where a drag ends once another window gets in the way.
    func drag(from start: CGPoint, to end: CGPoint, inside sheet: AXUIElement) throws {
        func requireOurs(_ point: CGPoint) throws {
            try clock.check()
            guard isInFront else { throw LiveStop.blocked("app-not-in-front") }
            guard isInside(at: point, sheet) else {
                throw LiveStop.blocked("drag-point-covered")
            }
        }
        func post(_ type: CGEventType, _ point: CGPoint) {
            CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: point, mouseButton: .left)?.post(tap: .cghidEventTap)
            clock.sentInput()
            Thread.sleep(forTimeInterval: 0.03)
        }
        guard isStandIn else { throw LiveStop.blocked("drag-only-in-the-rehearsal") }
        // Made before the button goes down, so that it can always come up.
        guard let up = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: start, mouseButton: .left) else {
            throw LiveStop.blocked("click-unavailable")
        }
        try requireOurs(start)
        try requireOurs(end)
        let before = CGEvent(source: nil)?.location
        defer { if let before { CGWarpMouseCursorPosition(before) } }
        post(.mouseMoved, start)
        // A drag that starts should change this pasteboard.
        let drags = NSPasteboard(name: .drag), dragsBefore = drags.changeCount
        try requireOurs(start)
        guard !CGEventSource.buttonState(.combinedSessionState, button: .left) else { throw LiveStop.blocked("mouse-in-use") }
        // However this ends, the button is released: at the start, where a drop
        // changes nothing, unless the whole way and the end were right.
        var release = start
        defer {
            up.location = release
            up.post(tap: .cghidEventTap)
            clock.sentInput()
            Thread.sleep(forTimeInterval: 0.03)
        }
        post(.leftMouseDown, start)
        Thread.sleep(forTimeInterval: 0.25)
        // As a hand would: not too fast, and a moment on the target.
        for step in 1...50 {
            let part = min(1, CGFloat(step) / 30)
            let point = CGPoint(x: start.x + (end.x - start.x) * part, y: start.y + (end.y - start.y) * part)
            try clock.check()
            guard isInFront else { throw LiveStop.blocked("app-not-in-front") }
            guard let editor = try editor(), CFEqual(editor, sheet) else {
                throw LiveStop.blocked("editor-changed-during-drag")
            }
            post(.leftMouseDragged, point)
        }
        guard drags.changeCount != dragsBefore else { throw LiveStop.failed("drag-did-not-start") }
        // Nothing may have covered the place it drops on.
        try requireOurs(end)
        release = end
    }

    /// Whether what is on top at this point is the element or inside it.
    func isInside(at point: CGPoint, _ root: AXUIElement) -> Bool {
        var element: AXUIElement?
        var owner: pid_t = 0
        guard AXUIElementCopyElementAtPosition(AXUIElementCreateSystemWide(), Float(point.x), Float(point.y), &element) == .success,
              let element, AXUIElementGetPid(element, &owner) == .success, owner == pid else { return false }
        return isInside(element, root)
    }
}
#endif
