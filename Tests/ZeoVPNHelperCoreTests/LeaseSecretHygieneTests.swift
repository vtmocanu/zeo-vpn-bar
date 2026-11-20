import CryptoKit
import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

/// Fills every capability with one recognizable synthetic pattern.
private final class SentinelRandomSource: CapabilityRandomSource, @unchecked Sendable {
    static let bytes: [UInt8] = (0..<32).map { UInt8(truncatingIfNeeded: 0xA0 + $0 * 7) }

    func fill(_ buffer: UnsafeMutableRawBufferPointer) -> Bool {
        for index in buffer.indices { buffer[index] = Self.bytes[index] }
        return true
    }
}

private let sentinelVerifierBytes = Array(
    SHA256.hash(data: Data(LeaseCapability.verifierDomain.utf8) + Data(SentinelRandomSource.bytes))
)

/// Whether `dump` output lists `bytes` as consecutive element lines, which is
/// how a byte array reached by reflection is printed.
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

@Test
func dumpByteDetectorFindsAReflectedArray() {
    // Positive control for `dumpContainsBytes`: a plainly reflected byte array
    // is detected, so a verifier that lost its empty mirror would be too.
    struct Leaky { let bytes: [UInt8] }
    var text = ""
    dump(Leaky(bytes: sentinelVerifierBytes), to: &text)
    #expect(dumpContainsBytes(text, sentinelVerifierBytes))
    #expect(!dumpContainsBytes(text, SentinelRandomSource.bytes))
}

private func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// Every textual form of the injected capability and its verifier.
private let sentinels: (capability: [String], verifier: [String]) = {
    let capability = SentinelRandomSource.bytes
    let verifier = Array(SHA256.hash(data: Data(LeaseCapability.verifierDomain.utf8) + Data(capability)))
    return (
        capability: [
            Base64URLCodec.encode(capability),
            Data(capability).base64EncodedString(),
            hex(capability),
            hex(capability).uppercased(),
        ],
        verifier: [
            hex(verifier),
            hex(verifier).uppercased(),
            Data(verifier).base64EncodedString(),
            Base64URLCodec.encode(verifier),
        ]
    )
}()

private func expectClean(
    _ text: String,
    allowCapability: Bool = false,
    _ label: String,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    for sentinel in sentinels.verifier {
        #expect(!text.contains(sentinel), "verifier leaked into \(label)", sourceLocation: sourceLocation)
    }
    guard !allowCapability else { return }
    for sentinel in sentinels.capability {
        #expect(!text.contains(sentinel), "capability leaked into \(label)", sourceLocation: sourceLocation)
    }
}

private func expectClean(_ data: Data, allowCapability: Bool = false, _ label: String, sourceLocation: SourceLocation = #_sourceLocation) {
    expectClean(String(decoding: data, as: UTF8.self), allowCapability: allowCapability, label, sourceLocation: sourceLocation)
    // Raw bytes too, in case a binary form were ever written.
    #expect(data.range(of: Data(SentinelRandomSource.bytes)) == nil || allowCapability, "raw capability in \(label)", sourceLocation: sourceLocation)
}

@Test
func capabilityAndVerifierNeverLeaveTheCreateReply() throws {
    let sandbox = try LeaseStoreSandbox(random: SentinelRandomSource())
    let coordinator = sandbox.coordinator()

    let createBody = send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))
    let createWire = wireBytes(.leaseCreate, createBody)
    // Positive control: the sentinel detector sees the capability where it
    // legitimately is, the create reply.
    #expect(String(decoding: createWire, as: UTF8.self).contains(sentinels.capability[0]))
    expectClean(createWire, allowCapability: true, "create reply")

    let bytes = SentinelRandomSource.bytes
    let leaseID = try #require(
        try journalSnapshot(sandbox).leases.first { $0.createOperationID == operationID(1) }?.leaseID
    )
    var responses: [(PrivilegedIPCOperation, ResponseBody)] = []
    responses.append((.leaseCreate, send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))))
    responses.append((.leaseQuery, send(coordinator, .leaseQuery, queryPayload(profileA, leaseID, bytes))))
    responses.append((.leaseQuery, send(coordinator, .leaseQuery, queryPayload(profileB, leaseID, bytes))))
    responses.append((.leaseRemove, send(coordinator, .leaseRemove, removePayload(profileB, leaseID, bytes))))

    // The coordinator's reflection while the lease, and so its verifier, is
    // live: neither a textual nor a dumped-byte form may appear.
    var liveDump = ""
    dump(coordinator, to: &liveDump)
    expectClean(liveDump, "coordinator dump")
    #expect(!dumpContainsBytes(liveDump, sentinelVerifierBytes), "verifier bytes in coordinator dump")
    #expect(!dumpContainsBytes(liveDump, SentinelRandomSource.bytes), "capability bytes in coordinator dump")
    expectClean(String(describing: coordinator), "coordinator description")

    sandbox.fileSystem.inject(.removeDirectory)
    responses.append((.leaseRemove, send(coordinator, .leaseRemove, removePayload(profileA, leaseID, bytes))))
    responses.append((.leaseRecover, send(coordinator, .leaseRecover, recoverPayload(profileB, operationID(1)))))
    responses.append((.leaseRemove, send(coordinator, .leaseRemove, removePayload(profileA, leaseID, bytes))))
    responses.append((.lifecycleBeginUnregister, send(coordinator, .lifecycleBeginUnregister, beginPayload())))
    responses.append((.lifecycleCancelUnregister, send(coordinator, .lifecycleCancelUnregister, cancelPayload())))

    for (operation, body) in responses {
        expectClean(wireBytes(operation, body), "\(operation.rawValue) reply")
        if case .failure(let error) = body {
            expectClean(String(describing: error), "\(operation.rawValue) error")
        }
    }

    // Journal and every other file under the root.
    for (path, contents) in sandbox.treeSnapshot() {
        expectClean(contents, "file \(path)")
    }

    // And again after cleanup.
    var dumped = ""
    dump(coordinator, to: &dumped)
    expectClean(dumped, "coordinator dump after cleanup")
}

@Test
func journalEncodingIsAnAllowlist() throws {
    let engine = LeaseJournalSnapshot.Engine(
        attemptID: AttemptID(rawValue: "0000feed-0000-4000-8000-000000000001")!,
        interfaceUnit: 256,
        engineUID: 34_000,
        engineGID: 34_000,
        processID: 4_242,
        processStartSeconds: 1_700_000_000,
        processStartMicroseconds: 5
    )
    let snapshot = LeaseJournalSnapshot(
        schemaVersion: 2,
        mode: .quiescing,
        leases: [.init(leaseID: syntheticLeaseID(1), profileID: profileA, createOperationID: operationID(1), phase: .removing, engine: engine)],
        tombstones: [.init(createOperationID: operationID(2), profileID: profileB)],
        quarantinedIdentities: [34_001]
    )
    let object = try #require(
        try JSONSerialization.jsonObject(with: LeaseJournalCodec.encode(snapshot)) as? [String: Any]
    )
    #expect(Set(object.keys) == ["schemaVersion", "mode", "leases", "tombstones", "quarantinedIdentities"])
    let lease = try #require((object["leases"] as? [[String: Any]])?.first)
    #expect(Set(lease.keys) == ["leaseID", "profileID", "createOperationID", "phase", "engine"])
    let engineObject = try #require(lease["engine"] as? [String: Any])
    #expect(Set(engineObject.keys) == [
        "attemptID", "interfaceUnit", "engineUID", "engineGID", "processID", "processStartSeconds", "processStartMicroseconds",
    ])
    let tombstone = try #require((object["tombstones"] as? [[String: Any]])?.first)
    #expect(Set(tombstone.keys) == ["createOperationID", "profileID"])
    // The encoder always writes the current schema version.
    var expected = snapshot
    expected.schemaVersion = LeaseJournalSnapshot.currentSchemaVersion
    #expect(try LeaseJournalCodec.decode(LeaseJournalCodec.encode(snapshot)) == expected)
}

/// The helper target must take its storage root only from the compiled-in
/// constant: no public API accepts a path, URL, or root, and nothing reads
/// environment, arguments, or defaults.
@Test
func helperSourcesExposeNoPathTakingAPI() throws {
    let sources = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Sources/ZeoVPNHelper")
    // Recursive, so subdirectories such as Engine/ are covered.
    let walker = try #require(FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil))
    let base = sources.standardizedFileURL.path + "/"
    var files: [String] = []
    for case let url as URL in walker where url.pathExtension == "swift" {
        files.append(String(url.standardizedFileURL.path.dropFirst(base.count)))
    }
    #expect(files.contains("LeaseCoordinator.swift"))

    let forbiddenAnywhere = [
        "ProcessInfo", "UserDefaults", "CommandLine", "getenv", "FileManager", "#if DEBUG", "ZEOVPN_ADHOC_RUNNER",
    ]
    let forbiddenInPublic = ["path", "URL", "root", "String"]
    var scanned = 0
    for file in files {
        let text = try String(contentsOf: sources.appendingPathComponent(file), encoding: .utf8)
        for token in forbiddenAnywhere {
            #expect(!text.contains(token), "\(file) uses \(token)")
        }
        let signatures = publicCallableSignatures(in: text)
        scanned += signatures.count
        for signature in signatures {
            for token in forbiddenInPublic where signature.lowercased().contains(token.lowercased()) {
                Issue.record("\(file): public declaration mentions \(token): \(signature)")
            }
        }
    }
    // Positive control: the scan saw the coordinator's public entry points.
    #expect(scanned >= 5)
}

/// The text of each public function or initializer declaration, from `public`
/// to the opening brace, spanning multi-line parameter lists.
private func publicCallableSignatures(in text: String) -> [String] {
    var signatures: [String] = []
    var remainder = text[...]
    while let start = remainder.range(of: "public ") {
        let tail = remainder[start.lowerBound...]
        let end = tail.firstIndex(of: "{") ?? tail.endIndex
        let declaration = String(tail[..<end])
        let head = declaration.prefix(80)
        if head.contains("func ") || head.contains("init(") || head.contains("init?(") {
            signatures.append(declaration)
        }
        remainder = remainder[start.upperBound...]
    }
    return signatures
}
