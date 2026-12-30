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

    @Test("the fixture request names one label under the fixture domain and only through the graded APIs")
    func fixtureRequest() throws {
        for method in [NetworkSpikeMethod.getaddrinfo, .dscacheutil, .multiResolver] {
            let request = try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: .fixture, method: method)
            #expect(request.queryName == nonce.label + ".a.fixture.test.")
            #expect(request.expectsFixtureAnswer)
        }
        #expect(throws: NetworkSpikeValidationError.schema) {
            try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: .fixture, method: .bindBypass)
        }
        #expect(try !NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: .base, method: .getaddrinfo).expectsFixtureAnswer)
    }

    private var fixtureName: String { nonce.label + ".a.fixture.test." }
    private func wire(_ dotted: String) -> [UInt8] {
        dotted.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0]
    }

    /// A reply to `question` (default the nonce's fixture name) with these
    /// answer records (owner, type, data); owner nil is the pointer to the
    /// question. `additional` sets ARCOUNT without adding a record.
    private func fixtureReply(_ records: [([UInt8]?, UInt16, [UInt8])], question: String? = nil, type: UInt8 = 1, qclass: UInt8 = 1,
                              qr: Bool = true, additional: UInt8 = 0, extra: [UInt8] = []) -> [UInt8] {
        var bytes: [UInt8] = [0x12, 0x34, qr ? 0x81 : 0x01, 0x80, 0, 1, 0, UInt8(records.count), 0, 0, 0, additional]
        bytes += wire(question ?? fixtureName) + [0, type, 0, qclass]
        for (owner, type, data) in records {
            bytes += (owner ?? [0xc0, 12]) + [UInt8(type >> 8), UInt8(type & 0xff), 0, 1, 0, 0, 0, 30, 0, UInt8(data.count)] + data
        }
        return bytes + extra
    }

    @Test("with the fixture expectation only a whole reply of the fixture's IPv4 answer for its name is the first answer")
    func fixtureAnswerReduction() {
        let fixtureA: ([UInt8]?, UInt16, [UInt8]) = (nil, 1, [203, 0, 113, 65])
        let aaaa: ([UInt8]?, UInt16, [UInt8]) = (nil, 28, [0x20, 1, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [0x80])
        func reply(_ bytes: [UInt8]) -> Int32 { zeovpn_lane_fixture_reply_outcome(bytes, bytes.count, fixtureName) }
        func query(_ bytes: [UInt8]) -> Int32 { zeovpn_lane_fixture_query_outcome(bytes, bytes.count, fixtureName) }
        let fixture = fixtureReply([fixtureA])
        #expect(reply(fixture) == 0 && query(fixture) == 0)
        #expect(query(fixtureReply([fixtureA], qr: false)) == 0)
        #expect(reply(fixtureReply([fixtureA, fixtureA])) == 0)
        // The name without its final dot, in other case, or spelled out as the owner.
        #expect(zeovpn_lane_fixture_reply_outcome(fixture, fixture.count, String(fixtureName.dropLast())) == 0)
        #expect(reply(fixtureReply([fixtureA], question: fixtureName.uppercased())) == 0)
        #expect(reply(fixtureReply([(wire(fixtureName), 1, [203, 0, 113, 65])])) == 0)
        // The legacy reducer is unchanged: the fixture's answer is merely another answer there.
        #expect(zeovpn_lane_dns_reply_outcome(fixture, fixture.count) == 2)
        // Mixed answers, in either order, and answers owned by another name.
        let other = wire("other.a.fixture.test")
        let mixedSets: [[([UInt8]?, UInt16, [UInt8])]] = [[fixtureA, (nil, 1, [203, 0, 113, 66])], [(nil, 1, [198, 51, 100, 80]), fixtureA],
            [fixtureA, aaaa], [aaaa, fixtureA], [fixtureA, (nil, 5, [0])], [(nil, 1, [203, 0, 113, 66])], [aaaa],
            [(nil, 28, [203, 0, 113, 65] + [UInt8](repeating: 0, count: 12))],
            [(other, 1, [203, 0, 113, 65])], [fixtureA, (other, 1, [203, 0, 113, 65])]]
        for mixed in mixedSets { #expect(reply(fixtureReply(mixed)) == 2 && query(fixtureReply(mixed)) == 2) }
        // Bound to the name and to an A/IN question.
        #expect(reply(fixtureReply([fixtureA], question: "n0000000000000000.a.fixture.test")) == 8)
        #expect(reply(fixtureReply([fixtureA], question: fixtureName + "extra")) == 8)
        #expect(reply(fixtureReply([fixtureA], question: "a.fixture.test")) == 8)
        #expect(reply(fixtureReply([fixtureA], question: nonce.label + ".a.fixture")) == 8)
        #expect(reply(fixtureReply([(wire(nonce.label + ".a.fixture"), 1, [203, 0, 113, 65])])) == 2)
        #expect(reply(fixtureReply([fixtureA], type: 28)) == 8)
        #expect(reply(fixtureReply([fixtureA], qclass: 3)) == 8)
        // Pointers: only the one to the question.
        for pointer: [UInt8] in [[0xc0, 13], [0xc0, 0], [0xc1, 12], [0x80, 12], [0x40, 12]] {
            #expect(reply(fixtureReply([(pointer, 1, [203, 0, 113, 65])])) == 8)
        }
        var pointedQuestion = fixtureReply([fixtureA])
        pointedQuestion.replaceSubrange(12..<(12 + wire(fixtureName).count), with: [0xc0, 12])
        #expect(reply(pointedQuestion) == 8)
        // Framing: trailing bytes, an announced additional record, a cut record, no answers.
        #expect(reply(fixtureReply([fixtureA], extra: [0])) == 8)
        #expect(reply(fixtureReply([fixtureA], additional: 1)) == 8)
        #expect(reply(Array(fixture.dropLast())) == 8)
        #expect(reply(fixtureReply([])) == 7)
        #expect(zeovpn_lane_fixture_reply_outcome(fixture, fixture.count, nil) == 8)
        #expect(zeovpn_lane_fixture_reply_outcome(fixture, fixture.count, "") == 8)
        #expect(zeovpn_lane_network_lookup_expecting("x.a.fixture.test.", 0, 2) == 8)
    }

    @Test("getaddrinfo results under the fixture expectation need every address to be its IPv4 answer")
    func fixtureAddrinfo() {
        func outcome(_ addresses: [[UInt8]]) -> Int32 {
            var storage = addresses.map { bytes -> sockaddr_storage in
                var value = sockaddr_storage()
                withUnsafeMutableBytes(of: &value) { raw in
                    if bytes.count == 4 {
                        var v4 = sockaddr_in(); v4.sin_family = sa_family_t(AF_INET)
                        withUnsafeMutableBytes(of: &v4.sin_addr) { $0.copyBytes(from: bytes) }
                        withUnsafeBytes(of: v4) { raw.copyMemory(from: $0) }
                    } else {
                        var v6 = sockaddr_in6(); v6.sin6_family = sa_family_t(AF_INET6)
                        withUnsafeMutableBytes(of: &v6.sin6_addr) { $0.copyBytes(from: bytes) }
                        withUnsafeBytes(of: v6) { raw.copyMemory(from: $0) }
                    }
                }
                return value
            }
            return storage.withUnsafeMutableBufferPointer { socks in
                var nodes = (0..<addresses.count).map { index in
                    addrinfo(ai_flags: 0, ai_family: addresses[index].count == 4 ? AF_INET : AF_INET6, ai_socktype: SOCK_STREAM, ai_protocol: 0,
                             ai_addrlen: socklen_t(addresses[index].count == 4 ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size),
                             ai_canonname: nil, ai_addr: UnsafeMutableRawPointer(socks.baseAddress! + index).assumingMemoryBound(to: sockaddr.self),
                             ai_next: nil)
                }
                return nodes.withUnsafeMutableBufferPointer { list in
                    for index in 0..<(list.count - 1) { list[index].ai_next = list.baseAddress! + index + 1 }
                    return zeovpn_lane_fixture_addrinfo_outcome(list.baseAddress)
                }
            }
        }
        let fixture: [UInt8] = [203, 0, 113, 65]
        let v6 = [0x20, 1, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [0x80]
        #expect(outcome([fixture]) == 0 && outcome([fixture, fixture]) == 0)
        #expect(outcome([fixture, [203, 0, 113, 66]]) == 2)
        #expect(outcome([[198, 51, 100, 80], fixture]) == 2)
        #expect(outcome([fixture, v6]) == 2 && outcome([v6, fixture]) == 2)
        #expect(outcome([fixture + [UInt8](repeating: 0, count: 12)]) == 2)
        #expect(zeovpn_lane_fixture_addrinfo_outcome(nil) == 2)
    }

    @Test("dscacheutil output with the fixture expectation is one record: the queried name and the fixture's answer")
    func fixtureDscacheutil() {
        let host = nonce.label + ".a.fixture.test"
        func outcome(_ text: String, success: Bool = true) -> NetworkSpikeLookupOutcome {
            NetworkSpikeInterpretation.dscacheutil(output: Data(text.utf8), success: success, fixture: host)
        }
        #expect(outcome("name: \(host)\nip_address: 203.0.113.65\n\n") == .firstAnswer)
        #expect(outcome("name: \(host).\nip_address: 203.0.113.65\n") == .firstAnswer)
        // Mixed answers, another name, a cut or extended record.
        #expect(outcome("name: \(host)\nip_address: 203.0.113.65\nip_address: 203.0.113.66\n") == .otherAnswer)
        #expect(outcome("name: \(host)\nip_address: 203.0.113.65\nipv6_address: 2001:db8::80\n") == .otherAnswer)
        #expect(outcome("name: \(host)\nip_address: 203.0.113.65\n\nname: \(host)\nip_address: 203.0.113.66\n") == .otherAnswer)
        #expect(outcome("name: other.a.fixture.test\nip_address: 203.0.113.65\n") == .otherAnswer)
        #expect(outcome("ip_address: 203.0.113.65\n") == .otherAnswer)
        #expect(outcome("name: \(host)\nip_address: 203.0.113.650\n") == .otherAnswer)
        #expect(outcome("name: \(host)\n ip_address: 203.0.113.65\n") == .otherAnswer)
        #expect(outcome("") == .noAnswer)
        #expect(outcome("name: \(host)\nip_address: 203.0.113.65\n", success: false) == .otherFailure)
        // The documentation rule is unchanged without the expectation.
        #expect(NetworkSpikeInterpretation.dscacheutil(output: Data("ip_address: 198.51.100.80\n".utf8), success: true) == .firstAnswer)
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
