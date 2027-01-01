import Foundation
import PrivilegedIPC
@testable import PrivilegedIPCCodec
import Testing
import VPNCore

// `engine.internet` and `network.internet`: the request, its answer and the
// words of the status. Sentinel values only.

private let requestIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
private let profileString = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
private let leaseString = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
private let attemptString = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
private let capabilityBytes = (0..<32).map { UInt8($0) }

private typealias Report = EngineInternetReport

private func number(_ value: UInt32) -> InternetRequestNumber { InternetRequestNumber(rawValue: value)! }

private func payload(_ overrides: [String: JSONValue] = [:], removing: String? = nil) -> JSONValue {
    var members: [String: JSONValue] = [
        "action": .string("on"),
        "attemptID": .string(attemptString),
        "capability": .string(Base64URLCodec.encode(capabilityBytes)),
        "leaseID": .string(leaseString),
        "number": .number("7"),
        "preparation": .number("0"),
        "profileID": .string(profileString),
        "testAddress": .null,
    ]
    for (key, value) in overrides { members[key] = value }
    if let removing { members[removing] = nil }
    return .object(members)
}

private func bytes(_ value: JSONValue) -> String { String(decoding: CanonicalJSONWriter.data(from: value), as: UTF8.self) }

private let outcomes: [Report.Ended.Outcome] = [.done, .cleanupPending] + Report.Reason.allCases.map { .refused($0) }

/// Every report with the longest numbers that its members allow.
private func allReports() -> [Report] {
    let highest = number(.max), before = number(.max - 1)
    var found: [Report] = []
    for state in Report.State.allCases {
        for last in [nil] + outcomes.map(Optional.some) {
            for givenBack in [nil] + Report.GivenBack.allCases.map(Optional.some) {
                for running in [nil, highest] {
                    let ended = last.map { Report.Ended(number: running == nil ? highest : before, outcome: $0) }
                    // Beside any outcome but its own good end the preparation
                    // is an older request.
                    let prepared = state != .testable ? nil : ended.map { ended in
                        ended.outcome == .done && ended.number.rawValue < .max - 1 ? ended.number : number(min(ended.number.rawValue - 1, .max - 2))
                    }
                    if let report = try? Report(state: state, running: running, last: ended, givenBack: givenBack, prepared: prepared) {
                        found.append(report)
                    }
                }
            }
        }
    }
    return found
}

/// The report that takes the most bytes in a status.
func longestInternet() throws -> EngineInternetReport {
    try #require(allReports().max { bytes(EngineInternetReportCodec.payload($0)).utf8.count < bytes(EngineInternetReportCodec.payload($1)).utf8.count })
}

@Suite("Codec: internet through one VPN")
struct EngineInternetCodecTests {
    @Test(arguments: InternetAction.allCases)
    func requestGoldenBytesAndRoundTrip(_ action: InternetAction) throws {
        let version = PrivilegedIPCWireContract.routeSliceProtocolVersion
        let highest = number(action == .off ? .max : action == .on ? .max - 1 : .max - 2)
        let address = action == .prepare ? IPAddressLiteral(rawValue: "255.255.255.254") : nil
        let preparation = action == .on ? number(.max - 2) : nil
        let request = try EngineInternetRequest(
            profileID: try #require(ProfileID(rawValue: profileString)), leaseID: try #require(LeaseID(rawValue: leaseString)),
            capability: try LeaseCapability(copying: capabilityBytes), attemptID: try #require(AttemptID(rawValue: attemptString)),
            action: action, number: highest, testAddress: address, preparation: preparation)
        let frame = try WireEnvelopeCodec.encodeEngineInternetRequest(
            requestID: #require(RequestID(rawValue: requestIDString)), protocolVersion: version, request: request)
        let data = frame.withUnsafeBytes { Data($0) }
        #expect(String(decoding: data, as: UTF8.self) == """
        {"operation":"engine.internet","payload":{"action":"\(action.rawValue)","attemptID":"\(attemptString)","capability":"\(Base64URLCodec.encode(capabilityBytes))","leaseID":"\(leaseString)","number":\(highest.rawValue),"preparation":\(preparation?.rawValue ?? 0),"profileID":"\(profileString)","testAddress":\(address.map { "\"\($0.rawValue)\"" } ?? "null")},"protocolVersion":\(version),"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
        guard case .decoded(let decoded) = WireEnvelopeCodec.decodeRequestFrame(data) else { Issue.record("expected a decoded frame"); return }
        let read = try RequestPayloadDecoders.decodeEngineInternet(decoded.payload)
        #expect(read.profileID.rawValue == profileString && read.leaseID.rawValue == leaseString && read.attemptID.rawValue == attemptString)
        #expect(read.action == action && read.number == highest)
        #expect(read.testAddress == address && read.preparation == preparation)
        #expect(read.withCapabilityBytes { Array($0) } == capabilityBytes)
    }

    @Test("the last number cannot be used for an on")
    func lastNumberIsForOff() throws {
        #expect(throws: EngineInternetRequest.NumberReservedForOff.self) {
            _ = try EngineInternetRequest(
                profileID: #require(ProfileID(rawValue: profileString)), leaseID: #require(LeaseID(rawValue: leaseString)),
                capability: LeaseCapability(copying: capabilityBytes), attemptID: #require(AttemptID(rawValue: attemptString)),
                action: .on, number: number(.max))
        }
    }

    @Test("a test address is IPv4 and goes with prepare only, and an on names an earlier preparation")
    func preparationAndAddress() throws {
        func decode(_ members: [String: JSONValue]) throws { _ = try RequestPayloadDecoders.decodeEngineInternet(payload(members)) }
        let address: JSONValue = .string("192.0.2.7")
        try decode(["action": .string("prepare"), "testAddress": address])
        try decode(["preparation": .number("6")])
        let bad: [[String: JSONValue]] = [
            ["action": .string("prepare")], ["testAddress": address], ["action": .string("off"), "testAddress": address],
            ["action": .string("prepare"), "testAddress": .string("2001:db8::1")],
            ["action": .string("prepare"), "testAddress": .string("vpn.example.com")],
            ["action": .string("prepare"), "testAddress": address, "preparation": .number("6")],
            ["action": .string("off"), "preparation": .number("6")], ["preparation": .number("7")], ["preparation": .number("8")],
            ["preparation": .number("-1")], ["preparation": .number("4294967296")],
        ]
        for members in bad {
            #expect(throws: CodecSemanticError(.invalidArgument)) { try decode(members) }
        }
    }

    @Test("a wrong key or type is an invalid request, a wrong value an invalid argument")
    func badRequests() {
        func decode(_ value: JSONValue) throws { _ = try RequestPayloadDecoders.decodeEngineInternet(value) }
        for key in ["action", "attemptID", "capability", "leaseID", "number", "preparation", "profileID", "testAddress"] {
            #expect(throws: CodecSemanticError(.invalidRequest)) { try decode(payload(removing: key)) }
        }
        let wrongType: [[String: JSONValue]] = [
            ["extra": .null], ["action": .bool(true)], ["action": .null], ["number": .string("7")], ["number": .null], ["capability": .number("1")],
            ["preparation": .null], ["preparation": .string("6")], ["testAddress": .number("1")], ["testAddress": .bool(false)],
        ]
        for bad in wrongType {
            #expect(throws: CodecSemanticError(.invalidRequest)) { try decode(payload(bad)) }
        }
        #expect(throws: CodecSemanticError(.invalidRequest)) { try decode(.array([])) }
        let wrongValue: [[String: JSONValue]] = [
            ["action": .string("ON")], ["action": .string("toggle")], ["action": .string("")], ["number": .number("0")],
            ["number": .number("-1")], ["number": .number("07")], ["number": .number("1.0")], ["number": .number("1e3")],
            ["number": .number("4294967296")],
            // The last number is kept for an `off`.
            ["number": .number("4294967295")],
            ["attemptID": .string(attemptString.uppercased())], ["leaseID": .string("x")],
            ["profileID": .string("x")], ["capability": .string(String(repeating: "A", count: 42) + "B")],
        ]
        for bad in wrongValue {
            #expect(throws: CodecSemanticError(.invalidArgument)) { try decode(payload(bad)) }
        }
    }

    @Test("every answer round-trips, a reason stands only beside refused, and nothing else decodes")
    func answers() throws {
        for (result, text) in [(EngineInternetResult.starting, "starting"), (.ended, "ended"), (.unchanged, "unchanged")] {
            let value = PayloadEncoders.engineInternetResultPayload(result)
            #expect(bytes(value) == "{\"outcome\":\"\(text)\",\"reason\":null}")
            #expect(try ResultPayloadDecoders.decodeEngineInternet(value) == result)
        }
        #expect(EngineInternetResult.Refusal.allCases.map(\.rawValue)
            == ["notOffered", "otherAttempt", "lowerNumber", "heldByAnother", "busy", "cleanupPending", "preparationGone"])
        for refusal in EngineInternetResult.Refusal.allCases {
            let value = PayloadEncoders.engineInternetResultPayload(.refused(refusal))
            #expect(bytes(value) == "{\"outcome\":\"refused\",\"reason\":\"\(refusal.rawValue)\"}")
            #expect(try ResultPayloadDecoders.decodeEngineInternet(value) == .refused(refusal))
        }
        let bad: [JSONValue] = [
            .object([:]), .array([]), .object(["outcome": .string("starting")]), .object(["outcome": .null, "reason": .null]),
            .object(["outcome": .string("done"), "reason": .null]), .object(["outcome": .string("refused"), "reason": .null]),
            .object(["outcome": .string("refused"), "reason": .string("noOffer")]),
            .object(["outcome": .string("starting"), "reason": .string("busy")]),
            .object(["outcome": .string("starting"), "reason": .null, "extra": .null]),
        ]
        for value in bad { #expect(throws: ResponseDecodeError.malformed) { _ = try ResultPayloadDecoders.decodeEngineInternet(value) } }
    }

    @Test("golden bytes of the status, and every report round-trips")
    func reports() throws {
        #expect(bytes(EngineInternetReportCodec.payload(.none)) == #"{"givenBack":null,"last":null,"prepared":null,"running":null,"state":"none"}"#)
        let running = try Report(state: .none, running: number(4), last: .init(number: number(3), outcome: .refused(.localRangeMissing)), givenBack: nil)
        #expect(bytes(EngineInternetReportCodec.payload(running))
            == #"{"givenBack":null,"last":{"number":3,"outcome":"refused","reason":"localRangeMissing"},"prepared":null,"running":4,"state":"none"}"#)
        let back = try Report(state: .none, running: nil, last: .init(number: number(3), outcome: .done), givenBack: .offerGone)
        #expect(bytes(EngineInternetReportCodec.payload(back))
            == #"{"givenBack":"offerGone","last":{"number":3,"outcome":"done","reason":null},"prepared":null,"running":null,"state":"none"}"#)
        let testable = try Report(state: .testable, running: nil, last: .init(number: number(3), outcome: .done), givenBack: nil, prepared: number(3))
        #expect(bytes(EngineInternetReportCodec.payload(testable))
            == #"{"givenBack":null,"last":{"number":3,"outcome":"done","reason":null},"prepared":3,"running":null,"state":"testable"}"#)
        #expect(Report.State.allCases.map(\.rawValue) == ["none", "on", "testable", "unknown", "cleanupPending"])
        #expect(Report.Reason.allCases.map(\.rawValue) == [
            "notConnected", "noNetwork", "noOffer", "serverLeavesOut", "userLeavesOut", "heldByAnother", "cleanupPending", "noWayAround", "routerNotProven",
            "tooManyWaysAround", "tooManyRoutes", "localRangeMissing", "routeTaken", "routesUnreadable", "routeFailed", "notRecorded", "outOfTime",
            "appGone", "replaced", "testAddressElsewhere",
        ])
        #expect(Report.GivenBack.allCases.map(\.rawValue) == ["offerGone", "routeLost", "routesUnreadable", "wayAroundLost", "localRangeMissing"])
        let all = allReports()
        // Each state without a reason of the helper's own, running or not;
        // such a reason only in two states, with nothing running.
        // `testable` needs an ended request.
        #expect(all.count == (outcomes.count + 1) * (4 * 2 + 2 * Report.GivenBack.allCases.count) + outcomes.count * 2)
        for report in all { #expect(EngineInternetReportCodec.decode(EngineInternetReportCodec.payload(report)) == report) }
    }

    @Test("a status that contradicts itself, or has an unknown word, does not decode")
    func badReports() {
        let ended: JSONValue = .object(["number": .number("3"), "outcome": .string("done"), "reason": .null])
        func decodes(_ overrides: [String: JSONValue], removing: String? = nil) -> Bool {
            var members: [String: JSONValue] = ["givenBack": .null, "last": ended, "prepared": .null, "running": .null, "state": .string("none")]
            for (key, value) in overrides { members[key] = value }
            if let removing { members[removing] = nil }
            return EngineInternetReportCodec.decode(.object(members)) != nil
        }
        #expect(decodes([:]) && decodes(["running": .number("4")]) && decodes(["givenBack": .string("routeLost")]))
        #expect(decodes(["state": .string("testable"), "prepared": .number("3"), "running": .number("4")]))
        for key in ["givenBack", "last", "prepared", "running", "state"] { #expect(!decodes([:], removing: key)) }
        func last(_ overrides: [String: JSONValue]) -> [String: JSONValue] {
            guard case .object(let members) = ended else { return [:] }
            return ["last": .object(members.merging(overrides) { $1 })]
        }
        let bad: [[String: JSONValue]] = [
            ["state": .string("testable")], ["prepared": .number("3")], ["state": .string("testable"), "prepared": .number("4")],
            ["state": .string("testable"), "prepared": .number("3"), "running": .number("3")],
            ["state": .string("testable"), "prepared": .number("3"), "last": .null],
            ["extra": .null], ["state": .string("partly")], ["state": .null], ["givenBack": .string("noOffer")], ["givenBack": .bool(true)],
            // The running request is the newest one.
            ["running": .number("3")], ["running": .number("2")], ["running": .number("0")], ["running": .string("4")],
            // A reason of the helper's own goes with the next request, and never stands beside traffic that is on.
            ["givenBack": .string("routeLost"), "running": .number("4")], ["givenBack": .string("routeLost"), "state": .string("on")],
            ["givenBack": .string("routeLost"), "state": .string("unknown")],
            last(["number": .number("0")]), last(["number": .null]), last(["outcome": .string("starting")]), last(["outcome": .string("refused")]),
            last(["reason": .string("noOffer")]), last(["outcome": .string("refused"), "reason": .string("busy")]),
            last(["outcome": .string("cleanupPending"), "reason": .string("noOffer")]), last(["extra": .null]), ["last": .array([])],
        ]
        for (index, overrides) in bad.enumerated() { #expect(!decodes(overrides), "bad report \(index)") }
        // A preparation is a `prepare` that ended well, and never the last number.
        let testable: [String: JSONValue] = ["state": .string("testable"), "prepared": .number("3")]
        #expect(decodes(testable))
        for outcome: [String: JSONValue] in [["outcome": .string("cleanupPending")], ["outcome": .string("refused"), "reason": .string("noOffer")]] {
            #expect(!decodes(testable.merging(last(outcome)) { $1 }))
        }
        let highest: JSONValue = .number("4294967295")
        #expect(!decodes(testable.merging(["prepared": highest]) { $1 }.merging(last(["number": highest])) { $1 }))
        // Nor the one before it: no number would be left for its `on`.
        let beforeHighest: JSONValue = .number("4294967294")
        #expect(!decodes(testable.merging(["prepared": beforeHighest]) { $1 }.merging(last(["number": beforeHighest])) { $1 }))
    }

    @Test("the next request follows the highest number in the status, also for an app that was started again")
    func nextNumber() throws {
        func next(_ action: InternetAction = .on, running: UInt32? = nil, last: UInt32? = nil) throws -> UInt32? {
            try Report(state: .none, running: running.map(number), last: last.map { .init(number: number($0), outcome: .done) }, givenBack: nil)
                .nextNumber(for: action)?.rawValue
        }
        #expect(Report.none.nextNumber(for: .on) == .first && InternetRequestNumber.first.rawValue == 1)
        #expect(try next(last: 7) == 8)
        #expect(try next(running: 9) == 10)
        #expect(try next(running: 9, last: 7) == 10)
        // The last number is kept for an `off`, so the traffic can always be given back.
        #expect(try next(last: .max - 2) == .max - 1)
        #expect(try next(.off, last: .max - 1) == .max && next(.off, running: .max - 1) == .max)
        #expect(try next(last: .max - 1) == nil)
        // A `prepare` leaves a number for the `on` after it.
        #expect(try next(.prepare, last: .max - 3) == .max - 2)
        #expect(try next(.prepare, last: .max - 2) == nil && next(.on, last: .max - 2) == .max - 1)
        // None is left. Counting from the start again would be refused as lower.
        #expect(try next(.off, last: .max) == nil && next(running: .max, last: 7) == nil)
        #expect(InternetRequestNumber(rawValue: 0) == nil)
    }
}
