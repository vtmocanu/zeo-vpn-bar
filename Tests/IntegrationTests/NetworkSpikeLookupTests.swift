import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import Testing

struct NetworkSpikeLookupTests {
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")
    @Test("lookup requests construct only nonce-prefixed .test names or the controlled short label")
    func namesAndMethods() throws {
        for name in [NetworkSpikeLookupName.base, .nested, .unmatched, .short] {
            for method in [NetworkSpikeMethod.getaddrinfo, .dscacheutil, .multiResolver, .bindBypass] {
                let request = try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: name, method: method)
                #expect(request.hostname.hasPrefix(nonce.label))
                #expect(name == .short || request.hostname.hasSuffix(".test"))
                let decoded = try JSONDecoder().decode(NetworkSpikeLookupRequest.self, from: JSONEncoder().encode(request))
                #expect(decoded.hostname == request.hostname && decoded.method == method)
            }
        }
        #expect(throws: NetworkSpikeValidationError.schema) {
            try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: .base, method: .dynamicStore)
        }
    }

    @Test("API reachable outcomes and paired evidence reject impossible interpretations")
    func reachableOutcomes() throws {
        #expect(NetworkSpikeMethod.getaddrinfo.lookupOutcomes == [.firstAnswer, .secondAnswer, .otherAnswer, .noSuchHost, .temporaryFailure, .otherFailure, .deadline])
        #expect(NetworkSpikeMethod.dscacheutil.lookupOutcomes == [.firstAnswer, .secondAnswer, .otherAnswer, .noAnswer, .otherFailure, .deadline])
        #expect(NetworkSpikeMethod.multiResolver.lookupOutcomes == Set(NetworkSpikeLookupOutcome.allCases))
        #expect(NetworkSpikeMethod.bindBypass.lookupOutcomes == [.firstAnswer, .secondAnswer, .otherAnswer, .noSuchHost, .temporaryFailure, .noAnswer, .otherFailure, .deadline])
        #expect(throws: NetworkSpikeValidationError.schema) {
            try NetworkSpikeLookupEvidence(method: .bindBypass, outcome: .negativeAnswer, fixtureReceiptCount: 1, matchedPhysicalCount: 0)
        }
        let evidence = try NetworkSpikeLookupEvidence(method: .getaddrinfo, outcome: .deadline, fixtureReceiptCount: 0, matchedPhysicalCount: 0)
        let record = try NetworkSpikeRecord(caseID: .serverSilent, method: .getaddrinfo, confidence: .measured,
            observation: .timeout, macOSBuild: .init("25G229"), elapsedMilliseconds: 60_000, capture: .init(), lookup: evidence)
        #expect(record.disposition == .inconclusive)
        #expect(try JSONDecoder().decode(NetworkSpikeRecord.self, from: JSONEncoder().encode(record)) == record)
        #expect(throws: NetworkSpikeValidationError.schema) {
            try NetworkSpikeRecord(caseID: .serverSilent, method: .getaddrinfo, confidence: .measured,
                observation: .timeout, macOSBuild: .init("25G229"), elapsedMilliseconds: 1,
                capture: .init(matchedPhysicalUDPQueries: 1), lookup: evidence)
        }
    }

    @Test("native answer reduction reports only documentation answers and fixed DNS outcomes")
    func answerReduction() throws {
        let queryBytes = Data([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 17])
            + Data(nonce.label.utf8) + Data([1, 97, 4, 116, 101, 115, 116, 0, 0, 1, 0, 1])
        let question = try NetworkSpikeDNS.question(queryBytes)
        for (mode, server, expected) in [(NetworkSpikeDNSMode.positive, NetworkSpikeDNSServer.first, Int32(0)),
                                         (.positive, .second, 1), (.negative, .first, 6), (.serverFailure, .first, 5), (.truncated, .first, 7)] {
            let response = try #require(NetworkSpikeDNS.response(to: question, mode: mode, nonce: nonce, zone: .a, server: server))
            #expect(response.withUnsafeBytes {
                zeovpn_lane_dns_reply_outcome($0.bindMemory(to: UInt8.self).baseAddress, response.count)
            } == expected)
        }
        #expect(zeovpn_lane_dns_reply_outcome(nil, 0) == 8)
        // dns_query's synthesized buffer: same reduction with QR clear; the
        // wire reducer still refuses it; a non-query opcode is refused either way.
        for (mode, server, expected) in [(NetworkSpikeDNSMode.positive, NetworkSpikeDNSServer.first, Int32(0)),
                                         (.positive, .second, 1), (.negative, .first, 6), (.serverFailure, .first, 5)] {
            var response = [UInt8](try #require(NetworkSpikeDNS.response(to: question, mode: mode, nonce: nonce, zone: .a, server: server)))
            #expect(zeovpn_lane_dns_query_outcome(response, response.count) == expected)
            response[2] &= 0x7f
            #expect(zeovpn_lane_dns_query_outcome(response, response.count) == expected)
            #expect(zeovpn_lane_dns_reply_outcome(response, response.count) == 8)
            response[2] |= 0x10
            #expect(zeovpn_lane_dns_query_outcome(response, response.count) == 8)
        }
        #expect(zeovpn_lane_dns_query_outcome(nil, 0) == 8)
        // SDK h_errno values: HOST_NOT_FOUND=1, TRY_AGAIN=2, NO_DATA=4.
        #expect(zeovpn_lane_dns_failure_outcome(1) == 3)
        #expect(zeovpn_lane_dns_failure_outcome(2) == 4)
        #expect(zeovpn_lane_dns_failure_outcome(4) == 7)
    }
}
