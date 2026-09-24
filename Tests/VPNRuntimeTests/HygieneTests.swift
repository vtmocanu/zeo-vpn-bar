import CredentialStore
import Foundation
import Testing
import VPNCore
import VPNRuntime
@testable import ProfileStore

private let secretSentinels: [[UInt8]] = [
    RuntimeFixtures.secretA,
    RuntimeFixtures.secretB,
    RuntimeFixtures.replacementA,
    ScriptedHelperLeaseService.capabilityBytes,
]

private func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// Every textual form a leaked secret could take in a dump or a file.
private func textualForms(_ bytes: [UInt8]) -> [String] {
    var forms = [hex(bytes), hex(bytes).uppercased(), Data(bytes).base64EncodedString()]
    if let text = String(bytes: bytes, encoding: .utf8) { forms.append(text) }
    return forms
}

/// Whether `dump` output lists `bytes` as consecutive element lines.
private func dumpContainsBytes(_ text: String, _ bytes: [UInt8]) -> Bool {
    let values = text.split(separator: "\n").compactMap { line -> Int? in
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("- ") else { return nil }
        return Int(trimmed.dropFirst(2))
    }
    let target = bytes.map(Int.init)
    guard values.count >= target.count else { return false }
    return (0...(values.count - target.count)).contains { Array(values[$0..<($0 + target.count)]) == target }
}

private func leaks(in text: String, names: Bool) -> [String] {
    var found: [String] = []
    for sentinel in secretSentinels {
        if textualForms(sentinel).contains(where: text.contains) || dumpContainsBytes(text, sentinel) {
            found.append("secret")
        }
    }
    if names {
        for name in [RuntimeFixtures.nameA, RuntimeFixtures.nameB] where text.contains(name) {
            found.append("name")
        }
    }
    return found
}

private func deepDump<T>(_ value: T) -> String {
    var text = ""
    dump(value, to: &text)
    return text
}

@Test(.timeLimit(.minutes(1)))
func theLeakDetectorFindsAPlantedCopy() {
    struct Leaky {
        let bytes: [UInt8]
        let label: String
    }
    let planted = deepDump(Leaky(bytes: RuntimeFixtures.secretA, label: RuntimeFixtures.nameB))
    #expect(leaks(in: planted, names: true).contains("secret"))
    #expect(leaks(in: planted, names: true).contains("name"))
    #expect(leaks(in: deepDump(ProfileRuntimeState.disconnected), names: true).isEmpty)
}

@Test(.timeLimit(.minutes(1)))
func emittedStatesErrorsAndFilesCarryNoSecretsOrNames() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    var values: [Any] = []

    // A: replacement with a persistence warning, then a release failure.
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let attemptA = try await h.coordinator.connect(profileID: a.id, promptingFor: [login])
    try await h.coordinator.submitCredential(
        profileID: a.id,
        attemptID: attemptA,
        slotID: login,
        secret: SecretBytes(copying: RuntimeFixtures.replacementA),
        remember: true
    )
    let sessionA = try #require(h.adapter.session(for: attemptA))
    h.backend.setWriteFailure(-25308)
    sessionA.emit(.authenticated)
    sessionA.emit(.connected)
    #expect(await h.awaitState(a.id) { $0 == .connectedWithPersistenceWarning(attemptA, slots: [login]) })
    h.backend.setWriteFailure(nil)
    h.helper.scriptRemove(.failed(.protocolError(.quiescing)))
    await h.coordinator.disconnect(profileID: a.id)

    // B: connected, then deleted with a failing credential sweep.
    _ = try await h.connectToConnected(b.id, saved: RuntimeFixtures.secretB)
    h.backend.setDeleteFailure(-25308)
    try await h.coordinator.deleteProfile(id: b.id)

    // Errors a caller can observe.
    do {
        try await h.coordinator.submitCredential(
            profileID: a.id,
            attemptID: attemptA,
            slotID: login,
            secret: SecretBytes(copying: RuntimeFixtures.secretA),
            remember: true
        )
    } catch {
        values.append(error)
    }
    do { try await h.coordinator.connect(profileID: b.id) } catch { values.append(error) }

    let states = h.recorder.all.map(\.1)
    #expect(states.contains { if case .cleanupPending = $0 { return true } else { return false } })
    values.append(contentsOf: states.map { $0 as Any })
    values.append(contentsOf: h.adapter.sessions.flatMap { session in
        [session.attemptID as Any, session.receivedMatches as Any]
    })

    for value in values {
        let dumped = deepDump(value)
        #expect(leaks(in: dumped, names: true).isEmpty, "leak in \(type(of: value))")
        let described = String(describing: value)
        #expect(!described.contains("\u{1b}"))
        #expect(!described.contains("\n"))
    }

    let manifest = String(decoding: try Data(contentsOf: h.paths.manifestFile), as: UTF8.self)
    #expect(leaks(in: manifest, names: true).isEmpty)
    let profiles = String(decoding: try Data(contentsOf: h.paths.profilesFile), as: UTF8.self)
    #expect(leaks(in: profiles, names: false).isEmpty)
}

@Test(.timeLimit(.minutes(1)))
func runtimeSourcesAvoidLoggingEnvironmentAndSecretStringConversion() throws {
    let sources = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Sources/VPNRuntime", isDirectory: true)
    let files = try FileManager.default.contentsOfDirectory(at: sources, includingPropertiesForKeys: nil)
        .filter { $0.pathExtension == "swift" }
    try #require(!files.isEmpty)

    let forbidden = ["String(decoding", "print(", "Logger", "os_log", "ProcessInfo", "getenv", "CommandLine", "NSLog"]
    var copySites: [String] = []
    for file in files {
        let text = try String(contentsOf: file, encoding: .utf8)
        for token in forbidden {
            #expect(!text.contains(token), "\(token) in \(file.lastPathComponent)")
        }
        copySites += Array(repeating: file.lastPathComponent, count: copyingByteAccesses(in: text))
    }
    // The single allowlisted staging duplicate (AttemptSecrets.stagingDuplicate).
    #expect(copySites == ["AttemptSecrets.swift"])
}

/// Counts `withUnsafeBytes` calls whose closure (or function argument) builds a
/// copyable value from the bytes: `Array`, `[UInt8]`, `Data`, or `String`,
/// called directly or passed as `.init`.
private func copyingByteAccesses(in text: String) -> Int {
    let copyMakers = ["Array(", "[UInt8](", "Data(", "String(", "Array.init", "[UInt8].init", "Data.init", "String.init"]
    let characters = Array(text)
    let needle = Array("withUnsafeBytes")
    var count = 0
    var index = 0
    while index + needle.count <= characters.count {
        guard Array(characters[index..<(index + needle.count)]) == needle else {
            index += 1
            continue
        }
        var cursor = index + needle.count
        while cursor < characters.count, characters[cursor] == " " { cursor += 1 }
        guard cursor < characters.count, let close = ["{": Character("}"), "(": Character(")")][characters[cursor]] else {
            index = cursor
            continue
        }
        let open = characters[cursor]
        var depth = 0
        var end = cursor
        while end < characters.count {
            if characters[end] == open { depth += 1 }
            if characters[end] == close {
                depth -= 1
                if depth == 0 { break }
            }
            end += 1
        }
        let body = String(characters[cursor..<min(end + 1, characters.count)])
        if copyMakers.contains(where: body.contains) { count += 1 }
        index = end
    }
    return count
}

@Test(.timeLimit(.minutes(1)))
func theByteCopyScanFlagsRetainedCopies() {
    // Positive controls for the scan: each shape of a copied-out secret counts.
    #expect(copyingByteAccesses(in: "let debugCopy = secret.withUnsafeBytes { Array($0) }") == 1)
    #expect(copyingByteAccesses(in: "x = s.withUnsafeBytes(Array.init)") == 1)
    #expect(copyingByteAccesses(in: "s.withUnsafeBytes { bytes in\n let d = Data(bytes)\n }") == 1)
    #expect(copyingByteAccesses(in: "s.withUnsafeBytes { $0.elementsEqual(expected) }") == 0)
}
