import AppControl
import Foundation
import Testing

@Suite("Control codec: round trips, refusal order and the pinned wire format", .timeLimit(.minutes(1)))
struct ControlCodecTests {
    private static let fullProfile = ControlProfileStatus(
        id: "p-1", name: "Profile A", backend: "openConnect", state: "failed", stateText: "Failed",
        failureCause: "authRejected",
        cleanup: ControlCleanup(scope: "leaseRelease", retryable: true, failures: ["route removal failed"]),
        connection: ControlConnection(
            interface: "utun7", reconnecting: true,
            settings: [ControlSettingRow(group: "received", id: "dns", title: "DNS servers", values: ["192.0.2.53"])],
            settingsOverflow: true,
            dns: ControlDNS(state: "publicationHeld", hold: "notApproved", text: "DNS held", skipped: ["192.0.2.54: over the route limit"],
                            warning: "The servers do not answer")
        ),
        reconnect: ControlReconnect(number: 2, limit: 5, secondsToNext: 5, text: "Reconnecting, try 2 of 5, in 5 s"),
        reconnectStopped: "Gave up after 5 tries"
    )

    static let everyResponse: [ControlResponse] = [
        .statusBegin(ControlAppStatus(store: "ready", helperText: "Helper ready"), profileCount: 2),
        .profileStatus(fullProfile),
        .profileStatus(ControlProfileStatus(id: "p-2", name: "B", backend: "openVPN", state: "disconnected", stateText: "Off")),
        .logsBegin(profileCount: 1),
        .profileLog(ControlProfileLog(id: "p-1", name: "Profile A", lines: ["one", "two"])),
        .end(profileCount: 0),
        .logEvent(ControlLogEvent(
            id: "p-1", name: "Profile A", lines: ["l"], skippedLines: 3, helperLinesMayBeMissing: true,
            droppedFrames: 2, attemptEnded: true, attemptStarted: true
        )),
        .error(ControlError(.ambiguousProfile, candidates: ["p-1", "p-2"])),
        .error(ControlError(.busy)),
    ]

    @Test("every response case survives encode then decode", arguments: everyResponse)
    func responseRoundTrip(_ response: ControlResponse) throws {
        let data = try ControlCodec.encode(response)
        #expect(try ControlCodec.decodeResponse(data) == response)
    }

    @Test("every request shape survives encode then decode")
    func requestRoundTrip() throws {
        for request in [
            ControlRequest(operation: .status),
            ControlRequest(operation: .logs),
            ControlRequest(operation: .logs, profile: "Profile A", follow: true),
            ControlRequest(operation: .status, refresh: true),
        ] {
            #expect(try ControlCodec.decodeRequest(ControlCodec.encode(request)) == request)
        }
    }

    @Test("a plain status is the envelope alone on the wire; refresh adds only refresh: true")
    func refreshOnTheWire() throws {
        let plain = try JSONSerialization.jsonObject(with: ControlCodec.encode(ControlRequest(operation: .status))) as? [String: Any]
        #expect(plain?.keys.sorted() == ["operation", "version"])
        let fresh = try JSONSerialization.jsonObject(
            with: ControlCodec.encode(ControlRequest(operation: .status, refresh: true))
        ) as? [String: Any]
        #expect(fresh?.keys.sorted() == ["operation", "refresh", "version"])
        #expect(fresh?["refresh"] as? Bool == true)
        let decoded = try ControlCodec.decodeRequest(rawBody(#"{"version":1,"operation":"status","refresh":true}"#))
        #expect(decoded == ControlRequest(operation: .status, refresh: true))
        #expect(try ControlCodec.decodeRequest(rawBody(#"{"version":1,"operation":"status"}"#)).refresh == false)
    }

    @Test("refresh is only true, only on a status, and only alone; anything else is malformed", arguments: [
        #"{"version":1,"operation":"status","refresh":false}"#,
        #"{"version":1,"operation":"status","refresh":"yes"}"#,
        #"{"version":1,"operation":"status","refresh":1}"#,
        #"{"version":1,"operation":"status","refresh":true,"profile":"A"}"#,
        #"{"version":1,"operation":"status","refresh":true,"follow":true}"#,
        #"{"version":1,"operation":"status","refresh":true,"follow":false}"#,
        #"{"version":1,"operation":"logs","refresh":true}"#,
        #"{"version":1,"operation":"connect","profile":"A","refresh":true}"#,
        #"{"version":1,"operation":"helperInstall","refresh":true}"#,
        #"{"version":1,"operation":"helperRemove","refresh":true}"#,
        #"{"version":1,"operation":"quit","refresh":true}"#,
        #"{"version":1,"operation":"showProfile","profile":"A","refresh":true}"#,
    ])
    func refreshMisuse(_ json: String) {
        #expect(throws: ControlDecodeError.malformed) { try ControlCodec.decodeRequest(rawBody(json)) }
    }

    @Test("a status answer carries helperFresh only when it is true")
    func helperFreshOnTheWire() throws {
        let plain = try ControlCodec.encode(ControlResponse.statusBegin(Fixture.app, profileCount: 0))
        #expect(!String(decoding: plain, as: UTF8.self).contains("helperFresh"))
        let freshApp = ControlAppStatus(store: "ready", helperText: "Helper ready", helper: "ready", helperFresh: true)
        let fresh = try ControlCodec.encode(ControlResponse.statusBegin(freshApp, profileCount: 0))
        #expect(try ControlCodec.decodeResponse(fresh) == .statusBegin(freshApp, profileCount: 0))
    }

    @Test("a status answer says how the app was opened only when it knows, also when that is no login")
    func openedAtLoginOnTheWire() throws {
        let unknown = try ControlCodec.encode(ControlResponse.statusBegin(Fixture.app, profileCount: 0))
        #expect(!String(decoding: unknown, as: UTF8.self).contains("openedAtLogin"))
        for mark in [false, true] {
            let app = ControlAppStatus(store: "ready", helperText: "Helper ready", openedAtLogin: mark)
            let known = try ControlCodec.encode(ControlResponse.statusBegin(app, profileCount: 0))
            #expect(String(decoding: known, as: UTF8.self).contains("\"openedAtLogin\":\(mark)"))
            #expect(try ControlCodec.decodeResponse(known) == .statusBegin(app, profileCount: 0))
        }
    }

    @Test("a request larger than the cap is refused as tooLarge before it is parsed")
    func oversizedRequest() {
        let oversized = Data(repeating: UInt8(ascii: "{"), count: ControlContract.maximumRequestBytes + 1)
        #expect(throws: ControlDecodeError.tooLarge) { try ControlCodec.decodeRequest(oversized) }
    }

    @Test("a request with another version is refused as unsupportedVersion, even when the rest is garbage")
    func wrongVersionRequest() {
        #expect(throws: ControlDecodeError.unsupportedVersion) {
            try ControlCodec.decodeRequest(rawBody(#"{"version":2,"operation":"status"}"#))
        }
        #expect(throws: ControlDecodeError.unsupportedVersion) {
            try ControlCodec.decodeRequest(rawBody(#"{"version":2,"operation":42,"extra":[null]}"#))
        }
        #expect(throws: ControlDecodeError.unsupportedVersion) {
            try ControlCodec.decodeRequest(rawBody(#"{"version":0}"#))
        }
    }

    @Test("a well-formed request naming an unknown operation is refused as unknownOperation")
    func unknownOperation() {
        #expect(throws: ControlDecodeError.unknownOperation) {
            try ControlCodec.decodeRequest(rawBody(#"{"version":1,"operation":"reconnect"}"#))
        }
        // The operation is checked before the selector.
        #expect(throws: ControlDecodeError.unknownOperation) {
            try ControlCodec.decodeRequest(rawBody(#"{"version":1,"operation":"reconnect","profile":""}"#))
        }
    }

    @Test("malformed JSON or missing fields are refused as malformed")
    func malformedRequests() {
        for json in [
            "not json",
            "",
            "[]",
            #"{"operation":"status"}"#,
            #"{"version":"1","operation":"status"}"#,
            #"{"version":1}"#,
            #"{"version":1,"operation":7}"#,
            #"{"version":1,"operation":"logs","follow":"yes"}"#,
        ] {
            #expect(throws: ControlDecodeError.malformed, "\(json)") { try ControlCodec.decodeRequest(rawBody(json)) }
        }
    }

    @Test("an empty selector or one over 256 bytes is malformed; exactly 256 bytes is accepted")
    func selectorBounds() throws {
        func request(_ profile: String) -> Data {
            rawBody(#"{"version":1,"operation":"logs","profile":"\#(profile)"}"#)
        }
        #expect(throws: ControlDecodeError.malformed) { try ControlCodec.decodeRequest(request("")) }
        let tooLong = String(repeating: "a", count: ControlContract.maximumSelectorBytes + 1)
        #expect(throws: ControlDecodeError.malformed) { try ControlCodec.decodeRequest(request(tooLong)) }
        // Bytes, not characters: 129 two-byte scalars are 258 bytes.
        let wide = String(repeating: "\u{00E9}", count: 129)
        #expect(throws: ControlDecodeError.malformed) { try ControlCodec.decodeRequest(request(wide)) }
        let exact = String(repeating: "a", count: ControlContract.maximumSelectorBytes)
        #expect(try ControlCodec.decodeRequest(request(exact)).profile == exact)
    }

    @Test("a response with another version is refused as unsupportedVersion")
    func wrongVersionResponse() {
        #expect(throws: ControlDecodeError.unsupportedVersion) {
            try ControlCodec.decodeResponse(rawBody(#"{"version":2,"kind":"end","profileCount":0}"#))
        }
        #expect(throws: ControlDecodeError.unsupportedVersion) {
            try ControlCodec.decodeResponse(rawBody(#"{"version":2,"kind":"somethingNew"}"#))
        }
    }

    @Test("a response missing its payload or with a negative count is malformed")
    func malformedResponses() {
        for json in [
            #"{"version":1,"kind":"end"}"#,
            #"{"version":1,"kind":"end","profileCount":-1}"#,
            #"{"version":1,"kind":"profileStatus"}"#,
            #"{"version":1,"kind":"unknownKind"}"#,
        ] {
            #expect(throws: ControlDecodeError.malformed, "\(json)") { try ControlCodec.decodeResponse(rawBody(json)) }
        }
    }

    @Test("golden: a status-begin frame encodes to exactly these sorted-key bytes")
    func goldenStatusBegin() throws {
        let data = try ControlCodec.encode(.statusBegin(
            ControlAppStatus(store: "ready", helperText: "Helper ready"), profileCount: 1
        ))
        let expected = #"{"app":{"helperText":"Helper ready","store":"ready"},"kind":"statusBegin","profileCount":1,"version":1}"#
        #expect(String(decoding: data, as: UTF8.self) == expected)
    }

    @Test("golden: a follow request encodes to exactly these bytes, and a plain one omits follow")
    func goldenRequests() throws {
        let follow = try ControlCodec.encode(ControlRequest(operation: .logs, profile: "Profile A", follow: true))
        #expect(String(decoding: follow, as: UTF8.self) == #"{"follow":true,"operation":"logs","profile":"Profile A","version":1}"#)
        let plain = try ControlCodec.encode(ControlRequest(operation: .status))
        #expect(String(decoding: plain, as: UTF8.self) == #"{"operation":"status","version":1}"#)
    }

    @Test("an announced profile count above the catalog limit is malformed, so a client never accumulates more")
    func profileCountIsBounded() throws {
        let over = ControlContract.maximumProfiles + 1
        for frame: ControlResponse in [
            .statusBegin(ControlAppStatus(store: "ready", helperText: "h"), profileCount: over),
            .logsBegin(profileCount: over), .end(profileCount: over),
        ] {
            let body = try ControlCodec.encode(frame)
            #expect(throws: ControlDecodeError.malformed) { try ControlCodec.decodeResponse(body) }
        }
        let limit = try ControlCodec.encode(.logsBegin(profileCount: ControlContract.maximumProfiles))
        #expect(try ControlCodec.decodeResponse(limit) == .logsBegin(profileCount: ControlContract.maximumProfiles))
    }

    @Test("followEnd round-trips")
    func followEndRoundTrips() throws {
        #expect(try ControlCodec.decodeResponse(ControlCodec.encode(.followEnd)) == .followEnd)
    }
}
