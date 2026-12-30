import CredentialStore
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D10 "Secret path", D11.6, A4 R2-1; PRD "Secret handling limits".
/// Two instruments over `dump` output: a string search (any `String`,
/// `Substring`, or `Character` copy) and a byte-sequence search (`dump` prints
/// one `- <decimal>` line per byte of a `[UInt8]`). The byte search runs over
/// the model's UI-owned properties only: the dependencies subtree holds the
/// Keychain double, which legitimately stores remembered bytes. Neither sees
/// bytes behind a raw pointer (`SecretBytes` storage).
@Suite("Acceptance: secret path", .timeLimit(.minutes(1)))
@MainActor
struct SecretPathAcceptanceTests {
    private func leaks(_ text: String) -> [String] {
        AccFixtures.sentinels.filter { text.contains($0) }
    }

    /// Sentinels whose UTF-8 bytes appear in `dumped` as consecutive dump lines.
    static func byteLeaks(_ dumped: String) -> [String] {
        let lines = dumped.split(separator: "\n").map { $0.drop { $0 == " " } }.joined(separator: "\n")
        return AccFixtures.sentinels.filter { sentinel in
            lines.contains(sentinel.utf8.map { "- \($0)" }.joined(separator: "\n"))
        }
    }

    /// Whether `take` refused the entry (the move-only result cannot go
    /// through `#expect`'s comparison).
    static func refused(_ entry: inout String) -> Bool {
        switch SecretEntry.take(&entry) {
        case .some: return false
        case .none: return true
        }
    }

    static let dependencyLabels = ["dependencies", "coordinator", "drain", "unlockObserver", "observationRegistrar"]

    /// A dump of each property the model owns for the UI, by label.
    static func uiOwnedDump(_ model: AppModel) -> (labels: [String], text: String) {
        var labels: [String] = []
        var text = ""
        for child in Mirror(reflecting: model).children {
            let label = child.label ?? "?"
            if dependencyLabels.contains(where: label.contains) { continue }
            labels.append(label)
            if label == "openEditors" || label == "_openEditors" {
                // An editor's own fields count; its way back to the model leads
                // to the stores' doubles, which may hold secrets.
                for editor in model.openEditors.compactMap(\.editor) {
                    for field in Mirror(reflecting: editor).children where field.label != "model" {
                        text += (field.label ?? "?") + "\n" + accDeepDump(field.value)
                    }
                }
                continue
            }
            text += label + "\n" + accDeepDump(child.value)
        }
        return (labels, text)
    }

    @Test("positive control: the scan finds a secret in an editor that only the model leads to")
    func scanReachesOpenEditors() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        #expect(!Self.uiOwnedDump(h.model).text.contains(AccFixtures.sentinels[0]))
        editor.typedName = AccFixtures.sentinels[0]
        #expect(Self.uiOwnedDump(h.model).text.contains(AccFixtures.sentinels[0]))
    }

    @Test("after a full credential journey no sentinel appears as text anywhere in the model, nor as bytes in its UI-owned state, messages, or errors")
    func journeyLeavesNoCopy() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        let slots = AccEngine.slots

        // Attempt 1: every slot typed, the first remembered; the save fails
        // after sign-in, then the retry succeeds; the user disconnects.
        let first = try #require(await rig.connectAnswering(profile.id, remember: [slots[0]]))
        #expect(rig.model.memoryOnly.count == 2)
        #expect(rig.model.slotDisplay(profile.id, slots[1]) == .memoryOnly)
        rig.backend.setWriteFailure(-25_293)
        #expect(await rig.signIn(profile.id, first))
        #expect(rig.state(profile.id) == .connectedWithPersistenceWarning(first, slots: [slots[0]: -25_293]))
        #expect(await accEventually { rig.model.slotDisplay(profile.id, slots[0]) == .persistenceWarning(status: -25_293) })
        rig.backend.setWriteFailure(nil)
        await rig.model.retryCredentialSave(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .connected(first) })
        #expect(rig.model.slotDisplay(profile.id, slots[0]) == .state(.saved))
        await rig.model.disconnect(profile.id)
        #expect(await rig.wait(profile.id) { $0.attemptID == nil })
        #expect(rig.model.memoryOnly.isEmpty)

        // Attempt 2: the saved slot is read back; a stale submit is refused
        // with a message; the engine rejects the sign-in.
        let second = try #require(await rig.connectAnswering(profile.id))
        #expect(second != first)
        #expect(rig.model.submitCredential(profileID: profile.id, slotID: slots[0], secret: accSecret(AccFixtures.sentinels[0]), remember: false) == nil)
        #expect(rig.model.profileMessages[profile.id] == .promptNoLongerActive)
        #expect(await accEventually { rig.engine.session(second)?.startedSlots == Set(slots) })
        rig.engine.drive(.authenticationRejected, second)
        #expect(await rig.wait(profile.id) { $0 == .failed(.authenticationRejected) })

        // Replace: prompts again with Remember preset for the saved slot; an
        // over-long entry is refused and reported; then the user cancels.
        #expect(rig.model.replaceableSlots(profile.id) == [slots[0]])
        await rig.model.replaceSavedCredential(profile.id)
        #expect(await rig.wait(profile.id) { $0.accPromptSlots?.contains(slots[0]) == true })
        #expect(rig.model.promptedSlots(profile.id).map { rig.model.remembersByDefault(profile.id, $0) } == rig.model.promptedSlots(profile.id).map { $0.id == slots[0] })
        var tooLong = String(repeating: "x", count: SecretEntry.maximumBytes + 1)
        #expect(Self.refused(&tooLong))
        rig.model.secretTooLong(profile.id)
        #expect(rig.model.profileMessages[profile.id] == .secretTooLong)
        await rig.model.disconnect(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .failed(.userCancelled) })

        // Observable kinds the journey produced.
        #expect(!rig.model.runtimeStates.isEmpty)
        #expect(!rig.model.profileMessages.isEmpty)
        #expect(!rig.model.credentialStates.isEmpty)

        let whole = accDeepDump(rig.model)
        #expect(leaks(whole).isEmpty)
        let owned = Self.uiOwnedDump(rig.model)
        #expect(owned.labels.contains { $0.contains("runtimeStates") })
        #expect(owned.labels.contains { $0.contains("memoryOnly") })
        #expect(owned.labels.contains { $0.contains("profileMessages") })
        #expect(leaks(owned.text).isEmpty)
        #expect(Self.byteLeaks(owned.text).isEmpty)
        for message in rig.model.profileMessages.values {
            #expect(leaks(message.text).isEmpty)
            #expect(Self.byteLeaks(accDeepDump(message)).isEmpty)
        }
        #expect(leaks(rig.backend.operations.map { "\($0)" }.joined()).isEmpty)

        // Positive control on the real journey: the byte instrument finds the
        // remembered secret where it legitimately lives, in the Keychain
        // double inside the dependencies subtree.
        #expect(Self.byteLeaks(whole) == [AccFixtures.sentinels[0]])
    }

    /// Positive control: the instrument finds a sentinel held as `String`
    /// several references deep, inside an actor, as a leaked model property
    /// would be.
    @Test("control: the dump instrument finds a sentinel nested in a class inside an actor inside a dictionary")
    func controlDumpFindsNestedString() async {
        final class Holder { let value: String; init(_ value: String) { self.value = value } }
        actor Box { let held: [String: Holder]; init(_ held: [String: Holder]) { self.held = held } }
        struct Outer { let box: Box }
        let outer = Outer(box: Box(["k": Holder(AccFixtures.sentinels[1])]))
        #expect(leaks(accDeepDump(outer)) == [AccFixtures.sentinels[1]])
    }

    @Test("SecretEntry.take yields exactly the typed UTF-8 bytes and empties the entry")
    func takeMovesBytes() {
        let typed = "p\u{E9}ss-\u{1F511}-" + AccFixtures.sentinels[2]
        var entry = typed
        let secret = SecretEntry.take(&entry)
        #expect(entry.isEmpty)
        #expect(secret?.withUnsafeBytes { Array($0) } == Array(typed.utf8))
        var other = typed
        SecretEntry.clear(&other)
        #expect(other.isEmpty)
    }

    @Test("SecretEntry.take accepts exactly 4 KiB and refuses one byte more, leaving the entry for the user")
    func takeEnforcesTheCap() {
        #expect(SecretEntry.maximumBytes == 4096)
        var ascii = String(repeating: "a", count: 4096)
        #expect(SecretEntry.take(&ascii)?.withUnsafeBytes { $0.count } == 4096)
        #expect(ascii.isEmpty)

        let over = String(repeating: "a", count: 4097)
        var refused = over
        #expect(Self.refused(&refused))
        #expect(refused == over)

        // Multi-byte: 1024 four-byte scalars fit; one more byte does not.
        var wide = String(repeating: "\u{1F511}", count: 1024)
        #expect(SecretEntry.take(&wide)?.withUnsafeBytes { $0.count } == 4096)
        var wideOver = String(repeating: "\u{1F511}", count: 1024) + "a"
        #expect(Self.refused(&wideOver))
    }
}
