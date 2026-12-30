import AppKit
import Foundation
import SwiftUI
import Testing
@testable import ZeoVPNBarUI

/// A login item that exists only in this object.
final class FakeLoginItem: LoginItemService, @unchecked Sendable {
    private let lock = NSLock()
    private var current: LoginItemStatus
    private var accepts = true
    private var calls: [String] = []
    private var held: [CheckedContinuation<Void, Never>] = []
    private var holdsNextRead = false

    init(_ status: LoginItemStatus) { current = status }

    var log: [String] { lock.withLock { calls } }
    var heldReads: Int { lock.withLock { held.count } }
    func set(_ status: LoginItemStatus) { lock.withLock { current = status } }
    func refuseChanges() { lock.withLock { accepts = false } }
    func holdNextRead() { lock.withLock { holdsNextRead = true } }
    func releaseReads() {
        let waiting = lock.withLock { defer { held = [] }; return held }
        waiting.forEach { $0.resume() }
    }

    /// Answers with the state from when the read began.
    func status() async -> LoginItemStatus {
        let (answer, holds) = lock.withLock { defer { holdsNextRead = false }; return (current, holdsNextRead) }
        if holds { await withCheckedContinuation { waiting in lock.withLock { held.append(waiting) } } }
        return answer
    }

    func turnOn() async { change("on", to: .on) }
    func turnOff() async { change("off", to: .off) }
    @MainActor func openSystemSettings() { lock.withLock { calls.append("settings") } }

    private func change(_ call: String, to status: LoginItemStatus) {
        lock.withLock {
            calls.append(call)
            if accepts { current = status }
        }
    }
}

/// PRD #54: open at login. Nothing here can reach the Mac's own login items.
@Suite("Open at login", .timeLimit(.minutes(1)))
@MainActor
struct LoginItemTests {
    private func model(_ item: FakeLoginItem) -> AppModel {
        let paths = AccFixtures.temporaryPaths()
        var dependencies = AppComposition.make(profileStorePaths: paths)
        dependencies.loginItem = item
        return AppModel(dependencies: dependencies)
    }

    @Test("the checkbox follows macOS, and can change only when the state is known to be on or off")
    func display() {
        for status in LoginItemStatus.allCases {
            let display = LoginItemDisplay(status: status, isChanging: false, failedChange: nil)
            #expect(display.isOn == (status == .on))
            #expect(display.canChange == (status == .on || status == .off))
            #expect(display.offersSystemSettings == (status == .approvalNeeded))
            #expect((display.note == nil) == display.canChange, "every blocked checkbox says why")
            #expect(display.problem == nil)
            #expect(!LoginItemDisplay(status: status, isChanging: true, failedChange: nil).canChange)
        }
        let unread = LoginItemDisplay(status: nil, isChanging: false, failedChange: nil)
        #expect(!unread.isOn && !unread.canChange)
    }

    @Test("the state is read at start, with no window open")
    func start() async throws {
        let h = try await UIHarness.make(start: false)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let item = FakeLoginItem(.on)
        var dependencies = h.model.dependencies
        dependencies.loginItem = item
        let model = AppModel(dependencies: dependencies).ignoringUnresponsiveHelper()
        await model.start()
        #expect(model.loginItemStatus == .on)
        #expect(item.log.isEmpty)
    }

    @Test("turning it on and off asks macOS once each, and shows what macOS then reports")
    func change() async {
        let item = FakeLoginItem(.off)
        let model = model(item)
        await model.setOpensAtLogin(true)
        #expect(model.loginItemStatus == .on)
        await model.setOpensAtLogin(false)
        #expect(model.loginItemStatus == .off)
        #expect(item.log == ["on", "off"])
        #expect(model.loginItemDisplay.problem == nil)
    }

    @Test("a change that macOS did not make is shown, and the checkbox keeps the real state", arguments: [true, false])
    func refused(value: Bool) async {
        let item = FakeLoginItem(value ? .off : .on)
        item.refuseChanges()
        let model = model(item)
        await model.setOpensAtLogin(value)
        #expect(model.loginItemDisplay.isOn == !value)
        #expect(model.loginItemDisplay.problem != nil)
        #expect(model.loginItemDisplay.canChange)
    }

    @Test("a change made in System Settings shows after the next read, and is not called a failure")
    func systemSettings() async {
        let item = FakeLoginItem(.off)
        let model = model(item)
        await model.setOpensAtLogin(true)
        for status in [LoginItemStatus.off, .approvalNeeded, .on, .off] {
            item.set(status)
            await model.refreshLoginItem()
            #expect(model.loginItemStatus == status)
            #expect(model.loginItemDisplay.problem == nil)
        }
    }

    @Test("an old failure does not come back after the state changed")
    func oldFailure() async {
        let item = FakeLoginItem(.off)
        item.refuseChanges()
        let model = model(item)
        await model.setOpensAtLogin(true)
        #expect(model.loginItemDisplay.problem != nil)
        item.set(.on)
        await model.refreshLoginItem()
        item.set(.off)
        await model.refreshLoginItem()
        #expect(model.loginItemDisplay.problem == nil)
    }

    @Test("macOS is asked for nothing when the state is already right, needs approval or is not known",
          arguments: [LoginItemStatus.on, .approvalNeeded, .unavailable, .notIncluded])
    func nothingToAsk(status: LoginItemStatus) async {
        let item = FakeLoginItem(status)
        let model = model(item)
        await model.setOpensAtLogin(true)
        #expect(item.log.isEmpty)
        #expect(model.loginItemStatus == status)
        #expect(!model.loginItemIsChanging)
    }

    @Test("a second change during the first one is ignored")
    func oneAtATime() async {
        let item = FakeLoginItem(.off)
        let model = model(item)
        item.holdNextRead()
        let first = Task { await model.setOpensAtLogin(true) }
        #expect(await eventually { item.heldReads == 1 })
        #expect(!model.loginItemDisplay.canChange)
        await model.setOpensAtLogin(true)
        #expect(item.log.isEmpty)
        item.releaseReads()
        await first.value
        #expect(item.log == ["on"])
        #expect(model.loginItemDisplay.isOn && model.loginItemDisplay.canChange)
    }

    @Test("a slow read does not replace the answer of a later one")
    func slowRead() async {
        let item = FakeLoginItem(.off)
        let model = model(item)
        item.holdNextRead()
        let slow = Task { await model.refreshLoginItem() }
        #expect(await eventually { item.heldReads == 1 })
        item.set(.on)
        await model.refreshLoginItem()
        item.releaseReads()
        await slow.value
        #expect(model.loginItemStatus == .on)
    }

    @Test("the settings page shows the row, and only its button opens System Settings")
    func page() async {
        let item = FakeLoginItem(.approvalNeeded)
        let model = model(item)
        await model.refreshLoginItem()
        let host = NSHostingView(rootView: SettingsPageView(model: model))
        host.frame = NSRect(x: 0, y: 0, width: 640, height: 700)
        host.layoutSubtreeIfNeeded()
        #expect(item.log.isEmpty)
        model.openLoginItemSettings()
        #expect(item.log == ["settings"])
    }

    @Test("a graph has no login item unless it is the production one of a live build")
    func onlyProduction() async throws {
        let graph = AppComposition.make(profileStorePaths: AccFixtures.temporaryPaths())
        #expect(await graph.loginItem.status() == .notIncluded)

        let root = ProductionSourceScanAcceptanceTests.sourceRoot
        let composition = try String(contentsOf: root.appendingPathComponent("Composition/AppComposition.swift"), encoding: .utf8)
        let start = try #require(composition.range(of: "static func production()"))
        let end = try #require(composition.range(of: "static func make(", range: start.upperBound..<composition.endIndex))
        let creation = "#if ZEOVPN_LIVE_XPC\n        dependencies.loginItem = SystemLoginItem()\n        #endif"
        #expect(composition[start.upperBound..<end.lowerBound].contains(creation))
        #expect(composition.components(separatedBy: "SystemLoginItem").count == 2, "created in one place")

        let adapter = try String(contentsOf: root.appendingPathComponent("Composition/SystemLoginItem.swift"), encoding: .utf8)
        let code = adapter.split(separator: "\n").filter { !$0.hasPrefix("//") }
        #expect(code.first == "#if ZEOVPN_LIVE_XPC" && code.last == "#endif")
    }
}
