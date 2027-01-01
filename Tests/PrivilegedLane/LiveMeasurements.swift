#if DEBUG
import Foundation
import HelperClient
import PrivilegedIPC
import PrivilegedIPCCodec
import VPNCore
import PrivilegedLaneProtocol

struct LiveSlotReport: Codable {
    struct Form: Codable { let category: String; let kinds: [String] }
    let slot: String
    let connected: Bool
    let cookieLength: Int?
    let cookieGrammar: Bool
    let forms: [Form]
    let failure: String?
    static func decode(_ body: Data) throws -> Self {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys).isSubset(of: ["slot", "connected", "cookieLength", "cookieGrammar", "forms", "failure"]) else { throw LaneMessageError.malformedHeader }
        let report = try JSONDecoder().decode(Self.self, from: body)
        guard ["A", "B"].contains(report.slot), report.cookieLength.map({ (1...4096).contains($0) }) ?? true,
              report.cookieGrammar == (report.cookieLength != nil), report.forms.count <= 16,
              report.failure.map({ ["runtime-failed", "cleanup-pending", "connect-timeout"].contains($0) }) ?? true,
              report.forms.allSatisfy({ ["_challenge", "other"].contains($0.category)
                  && (1...16).contains($0.kinds.count) && $0.kinds.allSatisfy({ ["text", "password", "select"].contains($0) }) }) else {
            throw LaneMessageError.malformedHeader
        }
        guard let forms = fields["forms"] as? [[String: Any]], forms.allSatisfy({ Set($0.keys) == ["category", "kinds"] }) else { throw LaneMessageError.malformedHeader }
        return report
    }
    var autofillBehaviourExpected: Bool {
        slot == "A" ? forms.allSatisfy({ $0.category == "_challenge" }) : forms.isEmpty
    }

    static func selfTest() throws {
        let profile = ProfileID(rawValue: "00000000-0000-4000-8000-000000000011")!
        let start = try EngineStartRequest(profileID: profile,
            leaseID: LeaseID(rawValue: "cccccccc-cccc-4ccc-8ccc-cccccccccccc")!,
            capability: LeaseCapability(copying: Array(repeating: 1, count: 32)),
            attemptID: AttemptID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!, engineProtocol: .anyConnect,
            connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/gateway")!,
            gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!,
            serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
            cookie: SecretBytes(copying: Array("sentinel-cookie-7f3a".utf8)), clientIdentity: nil)
        let frame = try WireEnvelopeCodec.encodeEngineStartRequest(
            requestID: RequestID(rawValue: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")!, protocolVersion: PrivilegedIPCWireContract.routeSliceProtocolVersion, request: start)
        let measurements = LiveMeasurements()
        frame.withUnsafeBytes { measurements.observeRequest(Data($0)) }
        let measured = measurements.report(slot: "A", id: profile, connected: true, failure: nil)
        guard measured.cookieLength == 20, measured.cookieGrammar else { throw LaneMessageError.ioFailure }
        let rejected = LiveMeasurements()
        rejected.observeRequest(Data([0]))
        guard rejected.report(slot: "A", id: profile, connected: false, failure: nil).cookieLength == nil else { throw LaneMessageError.ioFailure }
        let expected = Self(slot: "A", connected: true, cookieLength: 42, cookieGrammar: true,
                            forms: [.init(category: "_challenge", kinds: ["password"])], failure: nil)
        guard try decode(JSONEncoder().encode(expected)).autofillBehaviourExpected else { throw LaneMessageError.ioFailure }
        for changed in [Self(slot: "B", connected: true, cookieLength: 42, cookieGrammar: true, forms: expected.forms, failure: nil),
                        Self(slot: "A", connected: true, cookieLength: 42, cookieGrammar: true,
                             forms: [.init(category: "other", kinds: ["text"])], failure: nil)] {
            guard !(try decode(JSONEncoder().encode(changed))).autofillBehaviourExpected else { throw LaneMessageError.ioFailure }
        }
        var object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(expected)) as! [String: Any]
        object["host"] = "vpn.example.com"
        do { _ = try decode(JSONSerialization.data(withJSONObject: object)); throw LaneMessageError.ioFailure }
        catch LaneMessageError.malformedHeader {}
        object.removeValue(forKey: "host"); object["cookieLength"] = 4097
        do { _ = try decode(JSONSerialization.data(withJSONObject: object)); throw LaneMessageError.ioFailure }
        catch LaneMessageError.malformedHeader {}
        object["cookieLength"] = 42; object["forms"] = [["category": "_challenge", "kinds": ["password"], "label": "forbidden"]]
        do { _ = try decode(JSONSerialization.data(withJSONObject: object)); throw LaneMessageError.ioFailure }
        catch LaneMessageError.malformedHeader {}
    }
}

final class LiveMeasurements: @unchecked Sendable {
    private let lock = NSLock()
    private var cookies: [ProfileID: Int] = [:]
    private var forms: [String: [LiveSlotReport.Form]] = [:]
    func observeRequest(_ bytes: Data) {
        let decoded = WireEnvelopeCodec.decodeRequest(bytes)
        switch consume decoded {
        case .engineStart(let frame):
            let request = frame.takeRequest()
            let id = request.profileID
            let length = request.withCookieBytes { $0.count }
            lock.withLock { cookies[id] = length }
        default: break
        }
    }
    func observeForm(slot: String, form: GatewayAuthForm) {
        let kinds = form.fields.map { field in
            switch field.kind { case .text: "text"; case .password: "password"; case .select: "select" }
        }
        lock.withLock {
            forms[slot, default: []].append(.init(category: form.isSecondFactor ? "_challenge" : "other", kinds: kinds))
        }
    }
    func report(slot: String, id: ProfileID, connected: Bool, failure: String?) -> LiveSlotReport {
        lock.withLock {
            LiveSlotReport(slot: slot, connected: connected, cookieLength: cookies[id],
                cookieGrammar: cookies[id] != nil, forms: forms[slot] ?? [], failure: failure)
        }
    }
}

struct LiveMeasuredTransport: PrivilegedIPCTransport {
    let wrapped: LaneAgentTransport
    let measurements: LiveMeasurements
    func send(_ request: Data) async throws -> Data {
        measurements.observeRequest(request)
        return try await wrapped.send(request)
    }
}
#endif
