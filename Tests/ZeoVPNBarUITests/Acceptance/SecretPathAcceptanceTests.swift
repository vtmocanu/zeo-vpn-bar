import CredentialStore
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D10 "Secret path" and D11.6; PRD "Secret handling limits". The
/// instrument is a string search of `dump` output: it finds any `String`,
/// `Substring`, or `Character` copy of a sentinel reachable from the value. It
/// cannot see raw byte copies (`[UInt8]`, `SecretBytes`), which `dump` renders
/// as numbers or opaque storage; the Keychain double legitimately holds those.
@Suite("Acceptance: secret path", .timeLimit(.minutes(1)))
@MainActor
struct SecretPathAcceptanceTests {
    private func leaks(_ text: String) -> [String] {
        AccFixtures.sentinels.filter { text.contains($0) }
    }

    @Test("after a full credential journey no sentinel appears in a deep dump of the model, any message, or any error")
    func journeyLeavesNoTextCopy() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths)
        await rig.model.start()

        // Attempt 1: every slot typed, the first remembered, save fails after
        // authentication (persistence warning).
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { $0.accPromptSlots == AccEngine.slots })
        let first = try #require(rig.state(profile.id)?.attemptID)
        for (index, slot) in AccEngine.slots.enumerated() {
            #expect(await rig.wait(profile.id) { $0.accPromptSlots?.first == slot })
            var entry = AccFixtures.sentinels[index]
            let task = rig.model.submitCredential(profileID: profile.id, slotID: slot, secret: SecretEntry.take(&entry), remember: index == 0)
            #expect(entry.isEmpty)
            await task?.value
        }
        #expect(rig.model.memoryOnly.count == 2)
        #expect(await accEventually { rig.engine.session(first)?.startedSlots == Set(AccEngine.slots) })
        rig.backend.setWriteFailure(-25_293)
        rig.engine.drive(.authenticated, first)
        rig.engine.drive(.connected, first)
        #expect(await rig.wait(profile.id) { $0 == .connectedWithPersistenceWarning(first, slots: [AccEngine.slots[0]]) })
        #expect(leaks(accDeepDump(rig.model)).isEmpty)

        // The warning's retry succeeds, then the user disconnects.
        rig.backend.setWriteFailure(nil)
        try await rig.model.coordinator.retryCredentialPersistence(profileID: profile.id, attemptID: first)
        #expect(await rig.wait(profile.id) { $0 == .connected(first) })
        await rig.model.coordinator.disconnect(profileID: profile.id)
        #expect(await rig.wait(profile.id) { $0.attemptID == nil })
        #expect(rig.model.memoryOnly.isEmpty)

        // Attempt 2: the saved slot is read back, the others prompt again; the
        // user submits a stale secret, then the engine rejects the login.
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { $0.accPromptSlots == Array(AccEngine.slots.dropFirst()) })
        let second = try #require(rig.state(profile.id)?.attemptID)
        #expect(second != first)
        var stale = AccFixtures.sentinels[0]
        #expect(rig.model.submitCredential(profileID: profile.id, slotID: AccEngine.slots[0], secret: SecretEntry.take(&stale), remember: false) == nil)
        for index in 1 ..< 3 {
            let slot = AccEngine.slots[index]
            #expect(await rig.wait(profile.id) { $0.accPromptSlots?.first == slot })
            var entry = AccFixtures.sentinels[index]
            await rig.model.submitCredential(profileID: profile.id, slotID: slot, secret: SecretEntry.take(&entry), remember: false)?.value
        }
        #expect(await accEventually { rig.engine.session(second)?.startedSlots == Set(AccEngine.slots) })
        rig.engine.drive(.authenticationRejected, second)
        #expect(await rig.wait(profile.id) { $0 == .failed(.authenticationRejected) })
        await rig.model.connect(profile.id)
        await rig.model.connect(profile.id)
        #expect(rig.model.profileMessages[profile.id] == .runtime(.attemptInProgress))

        // The journey produced every observable kind: a state, a message.
        #expect(!rig.model.runtimeStates.isEmpty)
        #expect(!rig.model.profileMessages.isEmpty)

        #expect(leaks(accDeepDump(rig.model)).isEmpty)
        #expect(leaks(accDeepDump(rig.model.runtimeStates)).isEmpty)
        for message in rig.model.profileMessages.values {
            #expect(leaks(message.text).isEmpty)
            #expect(leaks(accDeepDump(message)).isEmpty)
        }
        #expect(leaks(rig.backend.operations.map { "\($0)" }.joined()).isEmpty)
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
        #expect(secret.withUnsafeBytes { Array($0) } == Array(typed.utf8))
        var other = typed
        SecretEntry.clear(&other)
        #expect(other.isEmpty)
    }

    @Test("SecretEntry.enforceLimit caps a typed secret at 4 KiB without splitting a character")
    func limitKeepsWholeCharacters() {
        #expect(SecretEntry.maximumBytes == 4096)
        var ascii = String(repeating: "a", count: 5000)
        SecretEntry.enforceLimit(&ascii)
        #expect(ascii.utf8.count == 4096)

        // 4-byte scalars: 1025 of them is 4100 bytes; the cap keeps 1024.
        var wide = String(repeating: "\u{1F511}", count: 1025)
        SecretEntry.enforceLimit(&wide)
        #expect(wide.utf8.count == 4096)
        #expect(wide.unicodeScalars.allSatisfy { $0 == "\u{1F511}" })

        var mixed = String(repeating: "a", count: 4094) + "\u{1F511}"
        SecretEntry.enforceLimit(&mixed)
        #expect(mixed == String(repeating: "a", count: 4094))

        var short = "abc"
        SecretEntry.enforceLimit(&short)
        #expect(short == "abc")
    }
}
