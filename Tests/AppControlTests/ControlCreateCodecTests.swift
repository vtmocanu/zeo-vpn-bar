import AppControl
import Foundation
import Testing

/// PRD #14: the create request is decoded strictly and bounded twice, by
/// field ceilings and by the frame cap.
@Suite("Control codec: profile creation", .timeLimit(.minutes(1)))
struct ControlCreateCodecTests {
    static let pin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    static let spec = ControlProfileSpec(
        name: "Profile C", engineProtocol: "globalProtect", gpEntry: "gateway", username: "test",
        endpoints: [.init(host: "192.0.2.1", port: "443")], serverPins: [pin]
    )

    /// A request body as JSON text, for hand-made shapes.
    static func body(_ spec: String, envelopeExtra: String = "") -> Data {
        Data("{\"version\":1,\"operation\":\"createProfile\",\"profileSpec\":\(spec)\(envelopeExtra)}".utf8)
    }

    static let validSpecJSON = "{\"name\":\"Profile C\",\"engineProtocol\":\"globalProtect\",\"gpEntry\":\"gateway\",\"endpoints\":[{\"host\":\"192.0.2.1\",\"port\":\"443\"}],\"serverPins\":[\"\(pin)\"]}"

    static func isMalformed(_ data: Data) -> Bool {
        do {
            _ = try ControlCodec.decodeRequest(data)
            return false
        } catch {
            return (error as? ControlDecodeError) == .malformed
        }
    }

    @Test("a create request round trips, and the created and refusal answers do too")
    func roundTrips() throws {
        let request = ControlRequest(operation: .createProfile, profileSpec: Self.spec)
        #expect(try ControlCodec.decodeRequest(ControlCodec.encode(request)) == request)
        let minimal = ControlRequest(operation: .createProfile, profileSpec: ControlProfileSpec(
            name: "A", engineProtocol: "anyConnect", endpoints: [], serverPins: []
        ))
        #expect(try ControlCodec.decodeRequest(ControlCodec.encode(minimal)) == minimal)
        for response: ControlResponse in [
            .profileCreated(ControlProfileCreated(id: "p-1", name: "Profile C", nameShared: true)),
            .error(ControlError(.invalidProfile, fieldErrors: [ControlFieldError(field: "serverPin", index: 1, message: "m")])),
            .error(ControlError(.profileCreationRefused, message: "Profile storage is unavailable.")),
            .error(ControlError(.profileSaveFailed, message: "m")),
        ] {
            #expect(try ControlCodec.decodeResponse(ControlCodec.encode(response)) == response)
        }
        #expect(!Self.isMalformed(Self.body(Self.validSpecJSON)))
    }

    @Test("an existing error frame keeps its wire form: no message or field errors keys")
    func existingErrorWire() throws {
        let text = String(decoding: try ControlCodec.encode(.error(ControlError(.busy))), as: UTF8.self)
        #expect(text == "{\"error\":{\"candidates\":[],\"code\":\"busy\"},\"kind\":\"error\",\"version\":1}")
    }

    @Test("unknown, secret-named, duplicate and ill-typed keys at every level are malformed", arguments: [
        // Envelope.
        body(validSpecJSON, envelopeExtra: ",\"password\":\"x\""),
        body(validSpecJSON, envelopeExtra: ",\"profile\":\"Profile A\""),
        body(validSpecJSON, envelopeExtra: ",\"follow\":true"),
        Data("{\"version\":1,\"operation\":\"createProfile\"}".utf8),
        // Spec.
        body(String(validSpecJSON.dropLast()) + ",\"password\":\"x\"}"),
        body(String(validSpecJSON.dropLast()) + ",\"certificatePassphrase\":\"x\"}"),
        body(String(validSpecJSON.dropLast()) + ",\"clientIdentityID\":\"x\"}"),
        body(String(validSpecJSON.dropLast()) + ",\"name\":\"Other\"}"),
        body("{\"name\":7,\"engineProtocol\":\"anyConnect\",\"endpoints\":[],\"serverPins\":[]}"),
        body("{\"name\":\"A\",\"engineProtocol\":\"anyConnect\",\"username\":false,\"endpoints\":[],\"serverPins\":[]}"),
        body("{\"name\":\"A\",\"engineProtocol\":\"anyConnect\",\"endpoints\":[]}"),
        body("{\"name\":\"A\",\"engineProtocol\":\"anyConnect\",\"endpoints\":[],\"serverPins\":[1]}"),
        // Endpoint.
        body("{\"name\":\"A\",\"engineProtocol\":\"anyConnect\",\"endpoints\":[{\"host\":\"h\",\"port\":\"1\",\"password\":\"x\"}],\"serverPins\":[]}"),
        body("{\"name\":\"A\",\"engineProtocol\":\"anyConnect\",\"endpoints\":[{\"host\":\"h\"}],\"serverPins\":[]}"),
        body("{\"name\":\"A\",\"engineProtocol\":\"anyConnect\",\"endpoints\":[{\"host\":\"h\",\"port\":443}],\"serverPins\":[]}"),
        body("{\"name\":\"A\",\"engineProtocol\":\"anyConnect\",\"endpoints\":[{\"host\":\"h\",\"port\":\"1\",\"port\":\"2\"}],\"serverPins\":[]}"),
    ])
    func strictKeys(_ data: Data) {
        #expect(Self.isMalformed(data))
    }

    /// A request for `spec`, and whether the app's decoder accepts it.
    static func decodes(_ spec: ControlProfileSpec) -> Bool {
        !isMalformed((try? ControlCodec.encode(ControlRequest(operation: .createProfile, profileSpec: spec))) ?? Data())
    }

    static func spec(
        name: String = "A", engineProtocol: String = "anyConnect", gpEntry: String? = nil, authGroup: String? = nil,
        username: String? = nil, host: String = "h", port: String = "443", endpoints: Int = 1, pins: [String] = []
    ) -> ControlProfileSpec {
        ControlProfileSpec(
            name: name, engineProtocol: engineProtocol, gpEntry: gpEntry, authGroup: authGroup, username: username,
            endpoints: Array(repeating: .init(host: host, port: port), count: endpoints), serverPins: pins
        )
    }

    @Test("every string field's ceiling is inclusive; one byte over it is malformed")
    func fieldCeilings() throws {
        let limit = ControlContract.maximumSpecFieldBytes
        let fields: [(String, (String) -> ControlProfileSpec)] = [
            ("name", { Self.spec(name: $0) }),
            ("engineProtocol", { Self.spec(engineProtocol: $0) }),
            ("gpEntry", { Self.spec(gpEntry: $0) }),
            ("authGroup", { Self.spec(authGroup: $0) }),
            ("username", { Self.spec(username: $0) }),
            ("host", { Self.spec(host: $0) }),
            ("port", { Self.spec(port: $0) }),
            ("pin", { Self.spec(pins: [$0]) }),
        ]
        for (field, make) in fields {
            #expect(Self.decodes(make(String(repeating: "a", count: limit))), "\(field) at its ceiling")
            #expect(!Self.decodes(make(String(repeating: "a", count: limit + 1))), "\(field) one byte over")
        }
        // Bytes, not characters: 256 four-byte scalars is exactly the ceiling.
        #expect(Self.decodes(Self.spec(name: String(repeating: "\u{1F600}", count: limit / 4))))
        #expect(!Self.decodes(Self.spec(name: String(repeating: "\u{1F600}", count: limit / 4) + "a")))
    }

    @Test("the endpoint and pin counts are inclusive ceilings; one more is malformed")
    func countCeilings() {
        #expect(Self.decodes(Self.spec(endpoints: ControlContract.maximumSpecEndpoints)))
        #expect(!Self.decodes(Self.spec(endpoints: ControlContract.maximumSpecEndpoints + 1)))
        #expect(Self.decodes(Self.spec(pins: Array(repeating: Self.pin, count: ControlContract.maximumSpecPins))))
        #expect(!Self.decodes(Self.spec(pins: Array(repeating: Self.pin, count: ControlContract.maximumSpecPins + 1))))
    }

    /// A profile at every domain limit the editor accepts: a 256-byte name of
    /// 64 characters, a 64-byte group, a 128-byte username, 16 distinct
    /// 253-byte hostnames and 4 distinct canonical pins.
    static let maximumValid: ControlProfileSpec = {
        let label = String(repeating: "a", count: 63)
        let hosts = (0..<16).map { index -> String in
            let last = String(UnicodeScalar(UInt8(ascii: "a") + UInt8(index))) + String(repeating: "d", count: 60)
            return [label, label, label, last].joined(separator: ".")
        }
        let pins = (1...4).map { "pin-sha256:" + Data(repeating: UInt8($0), count: 32).base64EncodedString() }
        return ControlProfileSpec(
            name: String(repeating: "\u{1F600}", count: 64), engineProtocol: "anyConnect",
            authGroup: String(repeating: "g", count: 64), username: String(repeating: "u", count: 128),
            endpoints: hosts.map { .init(host: $0, port: "65535") }, serverPins: pins
        )
    }()

    @Test("a maximum valid profile decodes; a request within every field ceiling but over the frame cap is refused before parsing")
    func frameCap() throws {
        let maxValid = Self.maximumValid
        #expect(maxValid.name.utf8.count == 256)
        #expect(maxValid.endpoints.allSatisfy { $0.host.utf8.count == 253 })
        #expect(Set(maxValid.endpoints.map(\.host)).count == 16)
        #expect(Set(maxValid.serverPins).count == 4)
        #expect(maxValid.serverPins.allSatisfy { $0.utf8.count == 55 })
        #expect(try ControlCodec.decodeRequest(ControlCodec.encode(ControlRequest(operation: .createProfile, profileSpec: maxValid))).profileSpec == maxValid)

        let big = ControlProfileSpec(
            name: String(repeating: "n", count: 1024), engineProtocol: "anyConnect",
            endpoints: Array(repeating: .init(host: String(repeating: "h", count: 1024), port: String(repeating: "1", count: 1024)), count: 32),
            serverPins: []
        )
        #expect(big.isWithinTransportCeilings)
        let data = try ControlCodec.encode(ControlRequest(operation: .createProfile, profileSpec: big))
        #expect(data.count > ControlContract.maximumRequestBytes)
        #expect(throws: ControlDecodeError.tooLarge) { try ControlCodec.decodeRequest(data) }
    }
}
