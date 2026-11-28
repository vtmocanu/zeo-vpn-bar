import AppControl
import Foundation
import Testing

@Suite("Control codec: connect and disconnect frames and requests", .timeLimit(.minutes(1)))
struct ControlActionCodecTests {
    private static let waiting = ControlStateEvent(
        id: "p-1", name: "Profile A", state: "connecting", stateText: "Connecting",
        inputRequest: "challenge-Passcode", droppedFrames: 3
    )
    private static let failed = ControlStateEvent(
        id: "p-1", name: "Profile A", state: "failed", stateText: "Failed", failureCause: "authRejected"
    )

    static let everyActionResponse: [ControlResponse] =
        [.actionBegin(waiting), .stateEvent(waiting), .stateEvent(failed), .followEnd]
        + ControlActionOutcome.allCases.map { outcome in
            .actionResult(ControlActionResult(outcome: outcome, state: failed, message: "why: \(outcome.rawValue)"))
        }
        + [.actionResult(ControlActionResult(outcome: .reached, state: waiting))]

    @Test("every action frame, and a result for every outcome, survives encode then decode", arguments: everyActionResponse)
    func actionResponseRoundTrip(_ response: ControlResponse) throws {
        let data = try ControlCodec.encode(response)
        #expect(try ControlCodec.decodeResponse(data) == response)
    }

    @Test("every outcome appears in the round trip set")
    func everyOutcomeCovered() {
        let covered = Set(Self.everyActionResponse.compactMap { response -> ControlActionOutcome? in
            guard case .actionResult(let result) = response else { return nil }
            return result.outcome
        })
        #expect(covered == Set(ControlActionOutcome.allCases))
    }

    @Test("connect and disconnect requests with a profile survive encode then decode")
    func actionRequestRoundTrip() throws {
        for operation in [ControlRequest.Operation.connect, .disconnect] {
            let request = ControlRequest(operation: operation, profile: "Profile A")
            #expect(request.isStream)
            #expect(try ControlCodec.decodeRequest(ControlCodec.encode(request)) == request)
        }
    }

    @Test("a connect or disconnect without a profile, or carrying follow, is malformed", arguments: [
        #"{"version":1,"operation":"connect"}"#,
        #"{"version":1,"operation":"disconnect"}"#,
        #"{"version":1,"operation":"connect","profile":null}"#,
        #"{"version":1,"operation":"connect","profile":"Profile A","follow":true}"#,
        #"{"version":1,"operation":"disconnect","profile":"Profile A","follow":true}"#,
        #"{"version":1,"operation":"connect","profile":""}"#,
    ])
    func malformedActionRequest(_ json: String) {
        #expect(throws: ControlDecodeError.malformed) { try ControlCodec.decodeRequest(rawBody(json)) }
    }

    @Test("an explicit follow false on a connect is accepted, so the refusal is about follow, not the key")
    func followFalseAccepted() throws {
        let request = try ControlCodec.decodeRequest(rawBody(#"{"version":1,"operation":"connect","profile":"A","follow":false}"#))
        #expect(request == ControlRequest(operation: .connect, profile: "A"))
    }

    @Test("an action frame without its payload is malformed", arguments: [
        #"{"version":1,"kind":"actionBegin"}"#,
        #"{"version":1,"kind":"stateEvent"}"#,
        #"{"version":1,"kind":"actionResult"}"#,
        #"{"version":1,"kind":"actionResult","result":{"outcome":"vanished","state":{"id":"p","name":"n","state":"s","stateText":"t","droppedFrames":0}}}"#,
    ])
    func malformedActionResponse(_ json: String) {
        #expect(throws: ControlDecodeError.malformed) { try ControlCodec.decodeResponse(rawBody(json)) }
    }

    @Test("golden: an action-result frame encodes to exactly these sorted-key bytes")
    func goldenActionResult() throws {
        let data = try ControlCodec.encode(.actionResult(ControlActionResult(
            outcome: .failed, state: Self.failed, message: "Sign-in rejected"
        )))
        let expected = #"{"kind":"actionResult","result":{"message":"Sign-in rejected","outcome":"failed","#
            + #""state":{"droppedFrames":0,"failureCause":"authRejected","id":"p-1","name":"Profile A","#
            + #""state":"failed","stateText":"Failed"}},"version":1}"#
        #expect(String(decoding: data, as: UTF8.self) == expected)
    }

    @Test("golden: a connect request encodes to exactly these bytes and omits follow")
    func goldenConnectRequest() throws {
        let data = try ControlCodec.encode(ControlRequest(operation: .connect, profile: "Profile A"))
        #expect(String(decoding: data, as: UTF8.self) == #"{"operation":"connect","profile":"Profile A","version":1}"#)
    }
}
