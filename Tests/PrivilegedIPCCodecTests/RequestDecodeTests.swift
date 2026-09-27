import Foundation
import PrivilegedIPC
@testable import PrivilegedIPCCodec
import Testing
import VPNCore

// The helper's single request-decode entry point: secret paths parsed in
// place into move-only storage, the check order of M1 brief A1.4, and the
// transport/semantic split. Sentinel values only.

private let requestIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
private let profileString = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
private let leaseString = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
private let attemptString = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
private let pinString = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let sentinelCookie = "sentinel-cookie-7f3a"
private let sentinelPassphrase = Array("sentinel-passphrase".utf8)
/// Two chunks: 3,072 bytes and 928.
private let sentinelPKCS12: [UInt8] = (0..<4_000).map { UInt8(truncatingIfNeeded: $0 &* 13 &+ 5) }

private func frame(operation: String, payload: String, protocolVersion: UInt16 = 2) -> Data {
    Data("{\"operation\":\"\(operation)\",\"payload\":\(payload),\"protocolVersion\":\(protocolVersion),\"requestID\":\"\(requestIDString)\",\"wireEnvelopeVersion\":1}".utf8)
}

private func quoted(_ text: String) -> String { "\"\(text)\"" }

private func chunkArray(_ bytes: [UInt8]) -> String {
    stride(from: 0, to: bytes.count, by: 3_072).map { start in
        quoted(Base64URLCodec.encode(Array(bytes[start..<min(start + 3_072, bytes.count)])))
    }.joined(separator: ",")
}

/// The raw JSON members of a valid `engine.start` payload.
private func startMembers(anyConnect: Bool = false) -> [String: String] {
    [
        "attemptID": quoted(attemptString),
        "capability": quoted(String(repeating: "A", count: 43)),
        "certificatePassphrase": anyConnect ? quoted(Base64URLCodec.encode(sentinelPassphrase)) : "null",
        "connectURL": quoted("https://vpn.example.com/gateway"),
        "cookie": quoted(sentinelCookie),
        "gatewayAddress": quoted("203.0.113.1"),
        "leaseID": quoted(leaseString),
        "pkcs12Chunks": anyConnect ? "[\(chunkArray(sentinelPKCS12))]" : "null",
        "profileID": quoted(profileString),
        "protocol": quoted(anyConnect ? "anyConnect" : "globalProtect"),
        "serverPin": quoted(pinString),
    ]
}

private func payload(_ members: [String: String]) -> String {
    "{" + members.sorted { $0.key < $1.key }.map { "\(quoted($0.key)):\($0.value)" }.joined(separator: ",") + "}"
}

private func startFrame(anyConnect: Bool = false, _ overrides: [String: String?] = [:]) -> Data {
    var members = startMembers(anyConnect: anyConnect)
    for (key, value) in overrides { members[key] = value }
    return frame(operation: "engine.start", payload: payload(members))
}

private enum Outcome: Equatable {
    case transport(PrivilegedIPCTransportErrorCode)
    case generic(FrameOperation)
    case engineStart
    case refused(FrameOperation, PrivilegedIPCErrorCode)
}

private func outcome(_ data: Data) -> Outcome {
    let result = WireEnvelopeCodec.decodeRequest(data)
    switch consume result {
    case .transportError(let code): return .transport(code)
    case .generic(let frame): return .generic(frame.operation)
    case .engineStart: return .engineStart
    case .refused(let refused): return .refused(refused.operation, refused.code)
    }
}

/// The decoded request, or nil with an issue recorded.
private func decodedStart(_ data: Data, sourceLocation: SourceLocation = #_sourceLocation) -> EngineStartRequest? {
    let result = WireEnvelopeCodec.decodeRequest(data)
    switch consume result {
    case .engineStart(let frame):
        #expect(frame.requestID.rawValue == requestIDString, sourceLocation: sourceLocation)
        #expect(frame.protocolVersion == 2, sourceLocation: sourceLocation)
        return frame.takeRequest()
    default:
        Issue.record("expected engine.start", sourceLocation: sourceLocation)
        return nil
    }
}

private let leasePayload = "{\"capability\":\"\(String(repeating: "A", count: 43))\",\"leaseID\":\"\(leaseString)\",\"profileID\":\"\(profileString)\"}"
private let invalidRequest = Outcome.refused(.known(.engineStart), .invalidRequest)
private let invalidArgument = Outcome.refused(.known(.engineStart), .invalidArgument)

@Suite("Codec: request decode and the secret-aware parse")
struct RequestDecodeTests {
    // MARK: Refusal of secret paths outside engine.start (unchanged from M1)

    @Test(arguments: ["cookie", "certificatePassphrase", "pkcs12Chunks"])
    func aSecretKeyOnAKnownOperationIsInvalidRequest(_ key: String) {
        let payload = "{\"\(key)\":\"sentinel\",\"leaseID\":\"\(leaseString)\"}"
        #expect(outcome(frame(operation: "lease.query", payload: payload)) == .refused(.known(.leaseQuery), .invalidRequest))
        let nullValued = "{\"\(key)\":null}"
        #expect(outcome(frame(operation: "health", payload: nullValued)) == .refused(.known(.health), .invalidRequest))
        let arrayValued = "{\"\(key)\":[\"AA\"]}"
        #expect(outcome(frame(operation: "engine.status", payload: arrayValued)) == .refused(.known(.engineStatus), .invalidRequest))
    }

    @Test
    func aSecretKeyOnAnUnknownOperationIsUnknownOperation() {
        #expect(outcome(frame(operation: "bogus", payload: "{\"cookie\":\"sentinel\"}")) == .refused(.unknown, .unknownOperation))
        #expect(outcome(frame(operation: "error", payload: "{\"pkcs12Chunks\":[1]}")) == .refused(.unknown, .unknownOperation))
    }

    @Test
    func engineStartWithABadKeySetIsInvalidRequest() {
        #expect(outcome(frame(operation: "engine.start", payload: "{\"cookie\":\"sentinel\"}")) == invalidRequest)
        #expect(outcome(frame(operation: "engine.start", payload: "{}")) == invalidRequest)
        #expect(outcome(startFrame(["cookie": nil])) == invalidRequest)
        #expect(outcome(startFrame(["pkcs12Chunks": nil])) == invalidRequest)
        #expect(outcome(startFrame(["serverPin": nil])) == invalidRequest)
        #expect(outcome(startFrame(["extra": "null"])) == invalidRequest)
    }

    @Test
    func secretFreeFramesDecodeAsBefore() {
        #expect(outcome(frame(operation: "lease.query", payload: leasePayload)) == .generic(.known(.leaseQuery)))
        #expect(outcome(frame(operation: "engine.status", payload: leasePayload)) == .generic(.known(.engineStatus)))
        #expect(outcome(frame(operation: "bogus", payload: "{}")) == .generic(.unknown))
        // A secret key nested below the payload's own members is not a secret path.
        #expect(outcome(frame(operation: "health", payload: "{\"nested\":{\"cookie\":\"x\"}}")) == .generic(.known(.health)))
        // Nor is one at the envelope level.
        let envelopeCookie = Data("{\"cookie\":\"x\",\"operation\":\"health\",\"payload\":{},\"protocolVersion\":1,\"requestID\":\"\(requestIDString)\",\"wireEnvelopeVersion\":1}".utf8)
        #expect(outcome(envelopeCookie) == .transport(.unsupportedWireEnvelope))
    }

    @Test
    func transportErrorsPassThrough() {
        #expect(outcome(Data("{".utf8)) == .transport(.invalidFrame))
        let badWire = Data("{\"operation\":\"health\",\"payload\":{},\"protocolVersion\":1,\"requestID\":\"\(requestIDString)\",\"wireEnvelopeVersion\":2}".utf8)
        #expect(outcome(badWire) == .transport(.unsupportedWireEnvelope))
        #expect(outcome(Data(repeating: 0x20, count: PrivilegedIPCWireContract.maximumFrameBytes + 1)) == .transport(.invalidFrame))
        // The header is still checked first for an engine.start.
        let badHeader = Data("{\"operation\":\"engine.start\",\"payload\":\(payload(startMembers())),\"protocolVersion\":2,\"requestID\":\"not-a-uuid\",\"wireEnvelopeVersion\":1}".utf8)
        #expect(outcome(badHeader) == .transport(.unsupportedWireEnvelope))
    }

    // MARK: engine.start decodes fully

    @Test
    func aGlobalProtectStartDecodes() throws {
        guard let request = decodedStart(startFrame()) else { return }
        #expect(request.profileID.rawValue == profileString)
        #expect(request.leaseID.rawValue == leaseString)
        #expect(request.attemptID.rawValue == attemptString)
        #expect(request.engineProtocol == .globalProtect)
        #expect(request.connectURL.rawValue == "https://vpn.example.com/gateway")
        #expect(request.gatewayAddress.rawValue == "203.0.113.1")
        #expect(request.serverPin.rawValue == pinString)
        #expect(request.withCapabilityBytes { Array($0) } == [UInt8](repeating: 0, count: 32))
        #expect(request.withCookieBytes { Array($0) } == Array(sentinelCookie.utf8))
        #expect(request.withClientIdentity { _ in true } == nil)
    }

    @Test
    func anAnyConnectStartWithAnIdentityDecodes() throws {
        guard let request = decodedStart(startFrame(anyConnect: true)) else { return }
        #expect(request.engineProtocol == .anyConnect)
        #expect(request.withClientIdentity { $0.withPassphraseBytes { Array($0) } } == sentinelPassphrase)
        #expect(request.withClientIdentity { $0.withPKCS12Bytes { Array($0) } } == sentinelPKCS12)
    }

    @Test
    func memberOrderAndEscapedKeysDoNotMatter() throws {
        // `operation` after `payload`, members in reverse order.
        let members = startMembers(anyConnect: true)
        let reversed = "{" + members.sorted { $0.key > $1.key }.map { "\(quoted($0.key)):\($0.value)" }.joined(separator: ",") + "}"
        let late = Data("{\"payload\":\(reversed),\"wireEnvelopeVersion\":1,\"requestID\":\"\(requestIDString)\",\"protocolVersion\":2,\"operation\":\"engine.start\"}".utf8)
        guard let request = decodedStart(late) else { return }
        #expect(request.withClientIdentity { $0.withPKCS12Bytes { Array($0) } } == sentinelPKCS12)

        // Keys are recognised after unescaping, so an escaped spelling is still a secret path.
        var escaped = startMembers()
        escaped["co\\u006fkie"] = escaped.removeValue(forKey: "cookie")
        guard let escapedRequest = decodedStart(frame(operation: "engine.start", payload: payload(escaped))) else { return }
        #expect(escapedRequest.withCookieBytes { Array($0) } == Array(sentinelCookie.utf8))
        #expect(outcome(frame(operation: "health", payload: "{\"c\\u006fokie\":\"x\"}")) == .refused(.known(.health), .invalidRequest))
        // A duplicate spelled two ways is a duplicate.
        var twice = startMembers()
        twice["co\\u006fkie"] = quoted("other")
        #expect(outcome(frame(operation: "engine.start", payload: payload(twice))) == .transport(.invalidFrame))
    }

    // MARK: Check order

    @Test
    func jsonTypeErrorsAreInvalidRequest() {
        for (key, value) in [
            ("cookie", "7"), ("cookie", "null"), ("cookie", "[\"AA\"]"), ("cookie", "{\"k\":\"sentinel\"}"),
            ("certificatePassphrase", "7"), ("certificatePassphrase", "[\"AA\"]"),
            ("pkcs12Chunks", quoted("AA")), ("pkcs12Chunks", "{}"),
            ("profileID", "7"), ("capability", "null"), ("protocol", "true"), ("serverPin", "[]"),
        ] {
            #expect(outcome(startFrame([key: value])) == invalidRequest, "\(key): \(value)")
        }
        // A non-string chunk element is a type error even inside an otherwise valid identity.
        #expect(outcome(startFrame(anyConnect: true, ["pkcs12Chunks": "[\"AA\",7]"])) == invalidRequest)
        // Type errors win over grammar errors elsewhere in the frame.
        #expect(outcome(startFrame(["cookie": "7", "profileID": quoted("x")])) == invalidRequest)
    }

    @Test
    func grammarAndDomainErrorsAreInvalidArgument() {
        let maximalCookie = String(repeating: "c", count: 4_096)
        for overrides: [String: String?] in [
            ["cookie": quoted("has space")],
            ["cookie": quoted("")],
            ["cookie": quoted("caf\u{E9}")],
            ["cookie": quoted("\\u0041bc")],
            ["cookie": quoted("a\\\"b")],
            ["profileID": quoted("x")],
            ["attemptID": quoted(attemptString.uppercased())],
            ["capability": quoted(String(repeating: "A", count: 42) + "B")],
            ["protocol": quoted("openVPN")],
            ["connectURL": quoted("http://vpn.example.com")],
            ["connectURL": quoted("https://vpn.example.com/?q=1")],
            ["gatewayAddress": quoted("2001:db8::1%en0")],
            ["serverPin": quoted("pin-sha256:short=")],
            // Both identity members or neither, and only for anyConnect.
            ["certificatePassphrase": quoted("AA")],
            ["pkcs12Chunks": "[\"AA\"]"],
            ["certificatePassphrase": quoted("AA"), "pkcs12Chunks": "[\"AA\"]"],
        ] {
            #expect(outcome(startFrame(overrides)) == invalidArgument, "\(overrides)")
        }
        #expect(outcome(startFrame(["cookie": quoted(maximalCookie)])) == .engineStart)
        for overrides: [String: String?] in [
            ["certificatePassphrase": quoted("AB")],
            ["certificatePassphrase": quoted("A")],
            ["certificatePassphrase": quoted("AA==")],
            ["certificatePassphrase": quoted("A\\u0041")],
            ["certificatePassphrase": quoted(String(repeating: "A", count: 1_367))],
            ["certificatePassphrase": "null"],
            ["pkcs12Chunks": "null"],
            ["pkcs12Chunks": "[]"],
            ["pkcs12Chunks": "[\"AB\"]"],
            ["pkcs12Chunks": "[\"AA\",\"AAAA\"]"],
            ["pkcs12Chunks": "[\"A\\u0041\"]"],
            ["pkcs12Chunks": "[" + Array(repeating: quoted(String(repeating: "A", count: 4_096)), count: 11).joined(separator: ",") + "]"],
            ["protocol": quoted("globalProtect")],
        ] {
            #expect(outcome(startFrame(anyConnect: true, overrides)) == invalidArgument, "\(overrides)")
        }
        #expect(outcome(startFrame(anyConnect: true, ["certificatePassphrase": quoted(String(repeating: "A", count: 1_366))])) == .engineStart)
    }

    @Test
    func secretValuesStillObeyTheParserLimits() {
        // A 4,097-byte cookie breaks the per-string limit: a transport error.
        #expect(outcome(startFrame(["cookie": quoted(String(repeating: "c", count: 4_097))])) == .transport(.invalidFrame))
        // Invalid UTF-8 inside a secret value is a transport error too.
        var bytes = [UInt8](startFrame())
        let marker = Array(sentinelCookie.utf8)
        let offset = try! #require(bytes.indices.first { bytes[$0...].starts(with: marker) })
        bytes[offset] = 0xFF
        #expect(outcome(Data(bytes)) == .transport(.invalidFrame))
        // 129 chunk elements exceed the element limit.
        let many = "[" + Array(repeating: "7", count: 129).joined(separator: ",") + "]"
        #expect(outcome(startFrame(anyConnect: true, ["pkcs12Chunks": many])) == .transport(.invalidFrame))
        // Elements of a wrong-typed secret value count toward the node limit.
        let nested = "[" + Array(repeating: "[" + Array(repeating: "0", count: 127).joined(separator: ",") + "]", count: 8).joined(separator: ",") + "]"
        #expect(outcome(startFrame(["cookie": nested])) == .transport(.invalidFrame))
        // Duplicate keys inside a skipped wrong-typed value, compared after unescaping.
        #expect(outcome(startFrame(["cookie": "{\"k\":1,\"\\u006b\":2}"])) == .transport(.invalidFrame))
        #expect(outcome(startFrame(["cookie": "{\"k\":1,\"l\":2}"])) == invalidRequest)
        // A duplicate secret key.
        let doubled = "{" + payload(startMembers()).dropFirst().dropLast() + ",\"cookie\":\"other\"}"
        #expect(outcome(frame(operation: "engine.start", payload: doubled)) == .transport(.invalidFrame))
    }

    /// A7 item 8 (R7-R11): the limits that bind secret values, each with a
    /// control just inside it.
    @Test
    func chunkAndSkippedValueLimits() {
        let full = quoted(String(repeating: "A", count: 4_096))
        // An escaped chunk poisons the identity even after a valid chunk (R7).
        #expect(outcome(startFrame(anyConnect: true, ["pkcs12Chunks": "[\(full),\"\\u0041A\"]"])) == invalidArgument)
        #expect(outcome(startFrame(anyConnect: true, ["pkcs12Chunks": "[\"AA\",\"\\u0041A\"]"])) == invalidArgument)
        #expect(outcome(startFrame(anyConnect: true, ["pkcs12Chunks": "[\(full),\"AA\"]"])) == .engineStart)
        // Chunk elements are charged as nodes (R8): 128 chunks plus 7 x 128 padding.
        let padding = "[" + Array(repeating: "[" + Array(repeating: "0", count: 128).joined(separator: ",") + "]", count: 7).joined(separator: ",") + "]"
        let chunks = "[" + Array(repeating: quoted("AA"), count: 128).joined(separator: ",") + "]"
        #expect(outcome(startFrame(anyConnect: true, ["pkcs12Chunks": chunks, "extra": padding])) == .transport(.invalidFrame))
        #expect(outcome(startFrame(anyConnect: true, ["pkcs12Chunks": "[\"AA\"]", "extra": padding])) == invalidRequest)
        // Limits inside a skipped wrong-typed value (R9-R11).
        func zeros(_ count: Int) -> String { "[" + Array(repeating: "0", count: count).joined(separator: ",") + "]" }
        func members(_ count: Int) -> String { "{" + (0..<count).map { "\"k\($0)\":0" }.joined(separator: ",") + "}" }
        #expect(outcome(startFrame(["cookie": zeros(129)])) == .transport(.invalidFrame))
        #expect(outcome(startFrame(["cookie": zeros(128)])) == invalidRequest)
        #expect(outcome(startFrame(["cookie": members(33)])) == .transport(.invalidFrame))
        #expect(outcome(startFrame(["cookie": members(32)])) == invalidRequest)
        // The cookie sits at depth 3, so six nested arrays reach the limit of 8.
        let deep = { (count: Int) in String(repeating: "[", count: count) + String(repeating: "]", count: count) }
        #expect(outcome(startFrame(["cookie": deep(7)])) == .transport(.invalidFrame))
        #expect(outcome(startFrame(["cookie": deep(6)])) == invalidRequest)
    }

    /// A22 item 24: secret members count toward the 32-member limit.
    @Test
    func secretMembersCountTowardTheMemberLimit() {
        func plain(_ count: Int) -> [String] { (0..<count).map { "\"k\($0)\":0" } }
        func payload(_ members: [String]) -> String { "{" + members.joined(separator: ",") + "}" }
        #expect(outcome(frame(operation: "health", payload: payload(plain(32) + ["\"cookie\":\"x\""]))) == .transport(.invalidFrame))
        #expect(outcome(frame(operation: "health", payload: payload(plain(31) + ["\"cookie\":\"x\""]))) == .refused(.known(.health), .invalidRequest))
        #expect(outcome(frame(operation: "health", payload: payload(plain(32)))) == .generic(.known(.health)))
    }

    /// A7 item 8 (R12, R13): the per-string limit counts decoded bytes of
    /// each escape: two for U+00E9, three for U+20AC, four for a surrogate pair.
    @Test
    func escapesCountTheirDecodedBytes() {
        func extra(_ escape: String, _ count: Int) -> Outcome {
            outcome(startFrame(["extra": quoted(String(repeating: escape, count: count))]))
        }
        #expect(extra("\\u00e9", 2_049) == .transport(.invalidFrame))
        #expect(extra("\\u00e9", 2_048) == invalidRequest)
        #expect(extra("\\u20ac", 1_366) == .transport(.invalidFrame))
        #expect(extra("\\u20ac", 1_365) == invalidRequest)
        #expect(extra("\\ud83d\\ude00", 1_025) == .transport(.invalidFrame))
        #expect(extra("\\ud83d\\ude00", 1_024) == invalidRequest)
        #expect(extra("\u{E9}", 2_049) == .transport(.invalidFrame))
        #expect(extra("\u{E9}", 2_048) == invalidRequest)
    }

    /// A16 item 19: duplicate keys compare by bytes after unescaping in every
    /// object; a canonically equivalent key a plain object already holds is
    /// refused too, because the tree cannot hold both; a leading U+FEFF is
    /// part of a key.
    @Test
    func keysCompareByBytesAndKeepALeadingByteOrderMark() throws {
        let precomposed = "caf\u{E9}"
        let decomposed = "cafe\u{301}"
        // Plain object: byte-identical after unescaping, and canonical collision.
        #expect(outcome(frame(operation: "health", payload: "{\"a\":1,\"\\u0061\":2}")) == .transport(.invalidFrame))
        #expect(outcome(frame(operation: "health", payload: "{\"\(precomposed)\":1,\"\(decomposed)\":2}")) == .transport(.invalidFrame))
        #expect(outcome(frame(operation: "health", payload: "{\"\(precomposed)\":1,\"cafe\":2}")) == .generic(.known(.health)))
        // Skipped secret value: byte-identical keys are refused; canonical
        // equivalents are distinct keys there.
        #expect(outcome(frame(operation: "health", payload: "{\"cookie\":{\"a\":1,\"\\u0061\":2}}")) == .transport(.invalidFrame))
        #expect(outcome(frame(operation: "health", payload: "{\"cookie\":{\"\(precomposed)\":1,\"\(decomposed)\":2}}")) == .refused(.known(.health), .invalidRequest))
        // A leading U+FEFF stays in the key, so it is not the envelope key.
        let bom = "\u{FEFF}"
        let value = try StrictJSONParser.parse(Data("{\"\(bom)a\":1}".utf8))
        #expect(value.objectKeys == ["\(bom)a"])
        #expect(value.member("a") == nil)
        let bomOperation = Data("{\"\(bom)operation\":\"health\",\"payload\":{},\"protocolVersion\":1,\"requestID\":\"\(requestIDString)\",\"wireEnvelopeVersion\":1}".utf8)
        #expect(outcome(bomOperation) == .transport(.unsupportedWireEnvelope))
    }

    /// A16 item 21: the plain-JSON request parse is for tests only; no
    /// production file calls it, so every frame the helper reads goes through
    /// the secret-aware `decodeRequest`.
    @Test
    func noProductionSourceCallsTheGenericRequestParse() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // PrivilegedIPCCodecTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repository root
        let rootPath = root.standardizedFileURL.path + "/"
        var scanned = 0
        var callers: [String] = []
        for directory in ["Sources", "App"] {
            let url = root.appendingPathComponent(directory, isDirectory: true)
            guard let walker = FileManager.default.enumerator(at: url, includingPropertiesForKeys: nil) else { continue }
            for case let file as URL in walker where file.pathExtension == "swift" {
                let text = try String(contentsOf: file, encoding: .utf8)
                scanned += 1
                let relative = String(file.standardizedFileURL.path.dropFirst(rootPath.count))
                for line in text.split(separator: "\n") where line.contains("decodeRequestFrame(") {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    if trimmed.hasPrefix("//") { continue }
                    if relative == "Sources/PrivilegedIPCCodec/WireEnvelopeCodec.swift",
                       trimmed.hasPrefix("package static func decodeRequestFrame(") {
                        continue
                    }
                    callers.append("\(relative): \(trimmed)")
                }
            }
        }
        #expect(scanned > 50)
        #expect(callers.isEmpty, "\(callers)")
    }

    @Test
    func aMaximalStartFitsTheEnvelopeBudget() throws {
        let pkcs12 = (0..<EngineWireLimits.pkcs12MaximumBytes).map { UInt8(truncatingIfNeeded: $0) }
        let passphrase = [UInt8](repeating: 0x5A, count: EngineWireLimits.certificatePassphraseMaximumBytes)
        let url = "https://vpn.example.com/" + String(repeating: "p", count: 2_048 - 24)
        let data = startFrame(anyConnect: true, [
            "certificatePassphrase": quoted(Base64URLCodec.encode(passphrase)),
            "pkcs12Chunks": "[\(chunkArray(pkcs12))]",
            "cookie": quoted(String(repeating: "c", count: 4_096)),
            "connectURL": quoted(url),
            "gatewayAddress": quoted("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
        ])
        #expect(data.count < 50_000)
        guard let request = decodedStart(data) else { return }
        #expect(request.withClientIdentity { $0.withPKCS12Bytes { Array($0) } } == pkcs12)
        #expect(request.withClientIdentity { $0.withPassphraseBytes { Array($0) } } == passphrase)
    }

    // MARK: No String for any secret value

    /// Counts the `String` values the parse creates. Every key, plain string
    /// and number is one; no secret value may add another.
    private func materializedStrings(_ data: Data) throws -> Int {
        var secrets = RequestSecrets()
        return try data.withUnsafeBytes { bytes in
            try InPlaceJSONParser.parse(bytes, rootRole: RequestSecrets.rootRole, sink: &secrets).materializedStrings
        }
    }

    @Test
    func noSecretValueBecomesAString() throws {
        // 16 keys, 10 plain strings (operation, requestID and eight payload
        // members) and 2 numbers.
        let expected = 28
        #expect(try materializedStrings(startFrame()) == expected)
        #expect(try materializedStrings(startFrame(anyConnect: true)) == expected)
        // Wrong-typed secret values are skipped without a String, keys included.
        #expect(try materializedStrings(startFrame(["cookie": "{\"k\":\"sentinel\",\"m\":[\"x\",7]}"])) == expected)
        #expect(try materializedStrings(startFrame(anyConnect: true, ["pkcs12Chunks": "[{\"k\":\"x\"},\"AA\"]"])) == expected)
        // Control: the same shape under a non-secret key does create Strings.
        #expect(try materializedStrings(startFrame(["extra": "{\"k\":\"sentinel\"}"])) == expected + 3)
        // Escaped secret values are refused without being decoded.
        #expect(try materializedStrings(startFrame(["cookie": quoted("\\u0041bc")])) == expected)
    }
}
