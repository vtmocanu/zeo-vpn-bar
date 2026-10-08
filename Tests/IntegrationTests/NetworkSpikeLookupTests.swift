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
    }
}
