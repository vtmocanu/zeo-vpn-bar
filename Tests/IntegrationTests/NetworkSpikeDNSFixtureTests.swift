import Foundation
import PrivilegedLaneProtocol
import Testing

struct NetworkSpikeDNSFixtureTests {
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")

    private func word(_ value: UInt16) -> [UInt8] { [UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)] }
    private func readWord(_ b: [UInt8], _ at: Int) -> UInt16 { UInt16(b[at]) * 256 + UInt16(b[at + 1]) }
    private func readLong(_ b: [UInt8], _ at: Int) -> UInt32 { b[at..<at + 4].reduce(0) { $0 * 256 + UInt32($1) } }
    private func name(_ text: String) -> [UInt8] {
        text.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0]
    }
    private func query(_ type: UInt16 = 1, domain: String? = nil) -> Data {
        Data([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
            + name(domain ?? nonce.label + ".probe.a.test") + word(type) + word(1))
    }
    private func answer(_ type: UInt16 = 1, mode: NetworkSpikeDNSMode = .positive, server: NetworkSpikeDNSServer = .first) throws -> [UInt8] {
        let q = try NetworkSpikeDNS.question(query(type))
        return Array(try #require(NetworkSpikeDNS.response(to: q, mode: mode, nonce: nonce, zone: .a, server: server)))
    }

    @Test("A and AAAA responses echo ID and question and carry distinguishable documentation answers")
    func positiveAnswers() throws {
        for type in [UInt16(1), 28] {
            for server in [NetworkSpikeDNSServer.first, .second] {
                let b = try answer(type, server: server)
                let q = try NetworkSpikeDNS.question(query(type))
                #expect(readWord(b, 0) == 0x1234)
                #expect(readWord(b, 2) == 0x8500)
                #expect(readWord(b, 4) == 1 && readWord(b, 6) == 1 && readWord(b, 8) == 0 && readWord(b, 10) == 0)
                #expect(Data(b[12..<12 + q.questionBytes.count]) == q.questionBytes)
                let rr = 12 + q.questionBytes.count
                #expect(Array(b[rr..<rr + 2]) == [0xc0, 0x0c])
                #expect(readWord(b, rr + 2) == type && readWord(b, rr + 4) == 1)
                #expect(readLong(b, rr + 6) == 60)
                #expect(readWord(b, rr + 10) == (type == 1 ? 4 : 16))
                let expected: [UInt8] = type == 1
                    ? (server == .first ? [198, 51, 100, 80] : [203, 0, 113, 80])
                    : [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [server == .first ? 0x80 : 0x81]
                #expect(Array(b[(rr + 12)...]) == expected)
            }
        }
    }

    @Test("NXDOMAIN includes an authoritative SOA with nonzero negative TTL; SOA query has an answer")
    func negativeSOA() throws {
        for (type, mode) in [(UInt16(1), NetworkSpikeDNSMode.negative), (UInt16(6), .positive)] {
            let b = try answer(type, mode: mode)
            #expect(readWord(b, 2) == (mode == .negative ? 0x8503 : 0x8500))
            #expect(readWord(b, 6) == (mode == .negative ? 0 : 1))
            #expect(readWord(b, 8) == (mode == .negative ? 1 : 0))
            let rr = 12 + (try NetworkSpikeDNS.question(query(type))).questionBytes.count
            let owner = name("a.test")
            #expect(Array(b[rr..<rr + owner.count]) == owner)
            let fields = rr + owner.count
            #expect(readWord(b, fields) == 6 && readWord(b, fields + 2) == 1)
            #expect(readLong(b, fields + 4) == 60)
            let rdata = name("ns.a.test") + name("hostmaster.a.test")
                + [0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 120, 0, 0, 0, 60]
            #expect(Int(readWord(b, fields + 8)) == rdata.count)
            #expect(Array(b[(fields + 10)...]) == rdata)
        }
    }

    @Test("SERVFAIL and truncation return only the question; silence never manufactures a reply")
    func failureModes() throws {
        for (mode, flags) in [(NetworkSpikeDNSMode.serverFailure, UInt16(0x8102)), (.truncated, 0x8300)] {
            let b = try answer(mode: mode)
            #expect(readWord(b, 2) == flags)
            #expect(readWord(b, 6) == 0 && readWord(b, 8) == 0 && readWord(b, 10) == 0)
            #expect(b.count == query().count)
        }
        let q = try NetworkSpikeDNS.question(query())
        #expect(NetworkSpikeDNS.response(to: q, mode: .silent, nonce: nonce, zone: .a, server: .first) == nil)
        let unsupported = try answer(65)
        #expect(readWord(unsupported, 2) == 0x8500 && readWord(unsupported, 6) == 0 && readWord(unsupported, 8) == 1)
    }

    @Test("nonce and domain boundaries reject another run and suffix lookalikes")
    func nonceBoundaries() throws {
        for domain in ["n0000000000000000.probe.a.test", nonce.label + ".probe.ba.test", nonce.label + ".probe.b.test"] {
            let q = try NetworkSpikeDNS.question(query(domain: domain))
            #expect(!q.matches(nonce: nonce, zone: .a))
            #expect(NetworkSpikeDNS.response(to: q, mode: .positive, nonce: nonce, zone: .a, server: .first) == nil)
        }
        let nested = try NetworkSpikeDNS.question(query(domain: nonce.label.uppercased() + ".probe.LAB.A.TEST"))
        #expect(nested.matches(nonce: nonce, zone: .a))
        #expect(throws: NetworkSpikeDNSError.nonce) { try NetworkSpikeNonce(hex: "0123456789abcdeg") }
    }

    @Test("truncated questions, pointers, multiple questions and trailing bytes are rejected")
    func malformedQuestions() throws {
        let valid = query()
        for length in 0..<valid.count {
            #expect(throws: (any Error).self) { try NetworkSpikeDNS.question(Data(valid.prefix(length))) }
        }
        var compression = Array(valid); compression[12] = 0xc0
        #expect(throws: NetworkSpikeDNSError.compression) { try NetworkSpikeDNS.question(Data(compression)) }
        var longLabel = Array(valid); longLabel[12] = 64
        #expect(throws: NetworkSpikeDNSError.label) { try NetworkSpikeDNS.question(Data(longLabel)) }
        var multiple = Array(valid); multiple[5] = 2
        #expect(throws: NetworkSpikeDNSError.header) { try NetworkSpikeDNS.question(Data(multiple)) }
        var response = Array(valid); response[2] |= 0x80
        #expect(throws: NetworkSpikeDNSError.header) { try NetworkSpikeDNS.question(Data(response)) }
        var wrongClass = Array(valid); wrongClass[wrongClass.count - 1] = 3
        #expect(throws: NetworkSpikeDNSError.question) { try NetworkSpikeDNS.question(Data(wrongClass)) }
        #expect(throws: NetworkSpikeDNSError.trailing) { try NetworkSpikeDNS.question(valid + Data([0])) }
        #expect(throws: NetworkSpikeDNSError.size) { try NetworkSpikeDNS.question(Data(repeating: 0, count: 513)) }
        let oversizedName = Array(repeating: String(repeating: "a", count: 63), count: 4).joined(separator: ".")
        #expect(throws: NetworkSpikeDNSError.size) { try NetworkSpikeDNS.question(query(domain: oversizedName)) }
    }

    @Test("EDNS options are bounded and do not get copied into fixture answers")
    func edns() throws {
        var b = Array(query()); b[11] = 1
        b += [0, 0, 41, 4, 0, 0, 0, 0x80, 0, 0, 4, 0, 12, 0, 0]
        let q = try NetworkSpikeDNS.question(Data(b))
        let result = try #require(NetworkSpikeDNS.response(to: q, mode: .positive, nonce: nonce, zone: .a, server: .first))
        #expect(readWord(Array(result), 10) == 0)
        for length in query().count..<b.count {
            #expect(throws: (any Error).self) { try NetworkSpikeDNS.question(Data(b.prefix(length))) }
        }
        b[b.count - 1] = 1
        #expect(throws: NetworkSpikeDNSError.opt) { try NetworkSpikeDNS.question(Data(b)) }
    }

    private func checksum(_ bytes: [UInt8]) -> UInt16 {
        // Independent wire check: pad, sum big-endian words, fold carries.
        let padded = bytes + (bytes.count.isMultiple(of: 2) ? [] : [0])
        var total = stride(from: 0, to: padded.count, by: 2).reduce(UInt32(0)) {
            $0 + UInt32(readWord(padded, $1))
        }
        while total > 0xffff { total = (total & 0xffff) + (total >> 16) }
        return UInt16(0xffff - total)
    }

    private func pseudo(_ source: [UInt8], _ destination: [UInt8], _ proto: UInt8, _ length: Int, _ ipv6: Bool) -> [UInt8] {
        source + destination + (ipv6 ? [0, 0] + word(UInt16(length)) + [0, 0, 0, proto] : [0, proto] + word(UInt16(length)))
    }

    private func packet(ipv6: Bool, tcp: Bool = false, tcpFlags: UInt8 = 2, dns: Data? = nil, server: NetworkSpikeDNSServer = .first,
                        destination override: [UInt8]? = nil) -> Data {
        let source: [UInt8] = ipv6 ? [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [0x10] : [192, 0, 2, 10]
        let destination = override ?? (ipv6 ? server.ipv6 : server.ipv4)
        var transport: [UInt8]
        let proto: UInt8 = tcp ? 6 : 17
        if tcp {
            transport = word(40_000) + word(53) + [0, 0, 0, 1, 0, 0, 0, 0, 0x50, tcpFlags, 0x10, 0, 0, 0, 0, 0]
        } else {
            let body = Array(dns ?? query())
            transport = word(40_000) + word(53) + word(UInt16(8 + body.count)) + [0, 0] + body
        }
        let checksumOffset = tcp ? 16 : 6
        let sum = checksum(pseudo(source, destination, proto, transport.count, ipv6) + transport)
        transport.replaceSubrange(checksumOffset..<checksumOffset + 2, with: word(sum == 0 ? 0xffff : sum))
        if ipv6 {
            return Data([0, 0, 0, 30, 0x60, 0, 0, 0] + word(UInt16(transport.count)) + [proto, 64] + source + destination + transport)
        }
        var header: [UInt8] = [0x45, 0] + word(UInt16(20 + transport.count)) + [0, 0, 0x40, 0, 64, proto, 0, 0] + source + destination
        header.replaceSubrange(10..<12, with: word(checksum(header)))
        return Data([0, 0, 0, 2] + header + transport)
    }

    private func fixture(_ mode: NetworkSpikeDNSMode = .positive) -> NetworkSpikeTunnelDNS {
        .init(nonce: nonce, zone: .a, server: .first, mode: mode)
    }

    @Test("IPv4 and IPv6 utun replies swap endpoints and have valid IP/UDP checksums", arguments: [false, true])
    func tunnelReplies(ipv6: Bool) throws {
        let request = packet(ipv6: ipv6)
        guard case let .udpQuery(type, reply) = fixture().receive(request) else {
            Issue.record("valid DNS request was refused"); return
        }
        #expect(type == 1)
        let response = Array(try #require(reply))
        let requestBytes = Array(request)
        #expect(response.prefix(4).elementsEqual(requestBytes.prefix(4)))
        let ip = Array(response.dropFirst(4))
        let source = ipv6 ? Array(ip[8..<24]) : Array(ip[12..<16])
        let destination = ipv6 ? Array(ip[24..<40]) : Array(ip[16..<20])
        #expect(source == (ipv6 ? NetworkSpikeDNSServer.first.ipv6 : NetworkSpikeDNSServer.first.ipv4))
        #expect(destination == (ipv6 ? Array(requestBytes[12..<28]) : Array(requestBytes[16..<20])))
        let offset = ipv6 ? 40 : 20
        let udp = Array(ip[offset...])
        #expect(readWord(udp, 0) == 53 && readWord(udp, 2) == 40_000)
        #expect(Int(readWord(udp, 4)) == udp.count && readWord(udp, 6) != 0)
        #expect(checksum(pseudo(source, destination, 17, udp.count, ipv6) + udp) == 0)
        if ipv6 { #expect(Int(readWord(ip, 4)) == udp.count) }
        else { #expect(Int(readWord(ip, 2)) == ip.count && checksum(Array(ip.prefix(20))) == 0) }
        #expect(readWord(udp, 8) == 0x1234 && readWord(udp, 10) == 0x8500)
    }

    @Test("TCP SYN including ECN is counted without a response; ACK and SYN-ACK are ignored", arguments: [false, true])
    func tcpObservation(ipv6: Bool) {
        #expect(fixture().receive(packet(ipv6: ipv6, tcp: true)) == .tcpSYN)
        #expect(fixture().receive(packet(ipv6: ipv6, tcp: true, tcpFlags: 0xc2)) == .tcpSYN)
        for flags in [UInt8(0x10), 0x12, 0x06, 0x03] {
            #expect(fixture().receive(packet(ipv6: ipv6, tcp: true, tcpFlags: flags)) == .ignored(.transport))
        }
    }

    @Test("every truncated IP packet is refused and corrupted transport is not answered", arguments: [false, true])
    func packetBounds(ipv6: Bool) {
        let valid = packet(ipv6: ipv6)
        for length in 0..<valid.count {
            guard case .ignored = fixture().receive(Data(valid.prefix(length))) else {
                Issue.record("truncated packet accepted"); return
            }
        }
        var b = Array(valid); b[b.count - 1] ^= 1
        #expect(fixture().receive(Data(b)) == .ignored(.checksum))
        b = Array(valid); b[3] = 255
        #expect(fixture().receive(Data(b)) == .ignored(.family))
        b = Array(valid); b[ipv6 ? 43 : 23] ^= 1
        if !ipv6 { b.replaceSubrange(14..<16, with: [0, 0]); b.replaceSubrange(14..<16, with: word(checksum(Array(b[4..<24])))) }
        #expect(fixture().receive(Data(b)) == .ignored(.destination))
        #expect(fixture().receive(Data(repeating: 0, count: 2_049)) == .ignored(.size))
    }

    @Test("fragmented packets are not reassembled, IPv6 zero checksums are refused, IPv4 allows zero")
    func fragmentAndChecksumPolicy() {
        var b = Array(packet(ipv6: false)); b[10] |= 0x20
        b.replaceSubrange(14..<16, with: [0, 0]); b.replaceSubrange(14..<16, with: word(checksum(Array(b[4..<24]))))
        #expect(fixture().receive(Data(b)) == .ignored(.fragmented))
        b = Array(packet(ipv6: true)); b[10] = 44
        #expect(fixture().receive(Data(b)) == .ignored(.fragmented))
        b = Array(packet(ipv6: true)); b.replaceSubrange(50..<52, with: [0, 0])
        #expect(fixture().receive(Data(b)) == .ignored(.checksum))
        b = Array(packet(ipv6: false)); b.replaceSubrange(30..<32, with: [0, 0])
        guard case .udpQuery = fixture().receive(Data(b)) else { Issue.record("IPv4 optional UDP checksum refused"); return }
    }

    @Test("silent UDP and unrelated names generate no tunnel response")
    func silentAndUnrelated() {
        #expect(fixture(.silent).receive(packet(ipv6: false)) == .udpQuery(type: 1, response: nil))
        #expect(fixture().receive(packet(ipv6: true, dns: query(domain: "foreign.test"))) == .ignored(.unrelated))
    }

    @Test("transport lengths, TCP header bounds and malformed DNS are independently refused", arguments: [false, true])
    func transportValidation(ipv6: Bool) {
        let offset = ipv6 ? 44 : 24
        var b = Array(packet(ipv6: ipv6)); b[offset + 5] ^= 1
        #expect(fixture().receive(Data(b)) == .ignored(.transport))
        b = Array(packet(ipv6: ipv6, tcp: true)); b[offset + 12] = 0x40
        #expect(fixture().receive(Data(b)) == .ignored(.transport))
        b = Array(packet(ipv6: ipv6, tcp: true)); b[offset + 12] = 0xf0
        #expect(fixture().receive(Data(b)) == .ignored(.transport))
        b = Array(packet(ipv6: ipv6, tcp: true)); b[offset + 16] ^= 1
        #expect(fixture().receive(Data(b)) == .ignored(.checksum))
        var malformed = Array(query()); malformed[12] = 0xc0
        #expect(fixture().receive(packet(ipv6: ipv6, dns: Data(malformed))) == .ignored(.dnsQuestion))
    }

    @Test("maximum legal matching question produces a bounded reply; oversized names fail")
    func maximumName() throws {
        let domain = nonce.label + "." + Array(repeating: String(repeating: "a", count: 63), count: 3).joined(separator: ".") + ".a.test"
        let q = try NetworkSpikeDNS.question(query(domain: domain))
        let response = try #require(NetworkSpikeDNS.response(to: q, mode: .negative, nonce: nonce, zone: .a, server: .first))
        #expect(response.count <= NetworkSpikeDNS.maximumBytes)
        let withExtraLabel = String(repeating: "b", count: 63) + "." + domain
        #expect(throws: NetworkSpikeDNSError.size) { try NetworkSpikeDNS.question(query(domain: withExtraLabel)) }
    }

    @Test("a refused fixture question reports its parse reason, query type and nonce attribution, never the name",
          arguments: [false, true])
    func questionRejectDiagnostics(ipv6: Bool) throws {
        // Resolver discovery probe: underscore labels, SVCB.
        let probe = fixture().observe(packet(ipv6: ipv6, dns: query(64, domain: "_dns.resolver.arpa")))
        #expect(probe.result == .ignored(.dnsQuestion) && probe.targetsFixture)
        #expect(probe.questionReject == .init(reason: .underscoreLabel, queryType: .svcb, carriesNonce: false, nameClass: .ddr))
        // A nonce-carrying question with a forbidden character in another label.
        let odd = fixture().observe(packet(ipv6: ipv6, dns: query(65, domain: nonce.label + ".pr*be.a.test")))
        #expect(odd.questionReject == .init(reason: .label, queryType: .https, carriesNonce: true))
        // Compression stops the tolerant walk before the type.
        var compressed = Array(query()); compressed[12] = 0xc0
        let pointer = fixture().observe(packet(ipv6: ipv6, dns: Data(compressed)))
        #expect(pointer.questionReject == .init(reason: .compression, queryType: .unreadable, carriesNonce: true))
        // An unexpected header flag on an otherwise valid question.
        var flagged = Array(query()); flagged[2] |= 0x80
        let header = fixture().observe(packet(ipv6: ipv6, dns: Data(flagged)))
        #expect(header.questionReject == .init(reason: .header, queryType: .a, carriesNonce: true))
        // Accepted and other ignored packets carry no reject.
        #expect(fixture().observe(packet(ipv6: ipv6)).questionReject == nil)
        #expect(NetworkSpikePacketObservation(result: .ignored(.checksum), targetsFixture: true,
                                              questionReject: probe.questionReject).questionReject == nil)
        var counts = NetworkSpikeFixtureCounts()
        try counts.account(probe); try counts.account(probe); try counts.account(odd)
        let probeReject = try #require(probe.questionReject)
        #expect(counts.criticalFixtureRejects == 3 && counts.questionRejects[probeReject] == 2)
        let encoded = String(decoding: try JSONEncoder().encode(counts), as: UTF8.self)
        #expect(!encoded.contains("resolver") && !encoded.contains(nonce.label))
        #expect(try JSONDecoder().decode(NetworkSpikeFixtureCounts.self, from: Data(encoded.utf8)) == counts)
    }

    @Test("only a strictly valid IN SVCB query for exactly _dns.resolver.arpa is classed ddr, and it stays critical", arguments: [false, true])
    func resolverDiscoveryClass(ipv6: Bool) throws {
        func observe(_ dns: Data) -> NetworkSpikePacketObservation { fixture().observe(packet(ipv6: ipv6, dns: dns)) }
        var edns = Array(query(64, domain: "_dns.resolver.arpa")); edns[11] = 1
        edns += [0] + word(41) + word(1232) + [0, 0, 0, 0] + word(0)
        for dns in [query(64, domain: "_dns.resolver.arpa"), query(64, domain: "_DNS.Resolver.ARPA"), Data(edns)] {
            let probe = observe(dns)
            #expect(probe.result == .ignored(.dnsQuestion) && probe.questionReject?.nameClass == .ddr)
            var counts = NetworkSpikeFixtureCounts()
            try counts.account(probe)
            #expect(counts.criticalFixtureRejects == 1 && counts.invalidatesCase)
            let encoded = try JSONEncoder().encode(counts)
            #expect(!String(decoding: encoded, as: UTF8.self).contains("resolver"))
            #expect(try JSONDecoder().decode(NetworkSpikeFixtureCounts.self, from: encoded) == counts)
        }
        let unclassed: [Data] = [
            query(65, domain: "_dns.resolver.arpa"),                         // HTTPS, not SVCB
            query(1, domain: "_dns.resolver.arpa"),                          // A
            query(64, domain: "_dns.resolver.arpa.a.test"),                  // longer name
            query(64, domain: "x._dns.resolver.arpa"),                       // extra leading label
            query(64, domain: "_dns._dns.resolver.arpa"),                    // underscore outside the first label
            query(64, domain: "_dot.resolver.arpa"),                         // other underscore label
            query(64, domain: "_dns.resolver"),                              // truncated name
            query(64, domain: "_dns.pr*be.arpa"),                            // invalid label
            query(64, domain: "_" + nonce.label + ".resolver.arpa"),         // nonce-bearing
        ]
        for dns in unclassed { #expect(observe(dns).questionReject?.nameClass == nil) }
        let valid = Array(query(64, domain: "_dns.resolver.arpa"))
        var chaos = valid; chaos[chaos.count - 1] = 3                      // class CH
        var response = valid; response[2] |= 0x80                          // QR set
        var twoQuestions = valid; twoQuestions[5] = 2
        var compressed = valid; compressed[12] = 0xc0
        var badOPT = valid; badOPT[11] = 1; badOPT += [0] + word(41) + word(1232) + [0, 0, 0, 0] + word(4)
        for dns in [chaos, response, twoQuestions, compressed, badOPT, valid + [0], Array(valid.dropLast())] {
            let observed = observe(Data(dns))
            #expect(observed.result == .ignored(.dnsQuestion) && observed.questionReject?.nameClass == nil)
        }
        // Buckets without the class still decode.
        let legacy = Data(#"{"reason":"underscoreLabel","queryType":"svcb","carriesNonce":false}"#.utf8)
        #expect(try JSONDecoder().decode(NetworkSpikeQuestionReject.self, from: legacy) == .init(reason: .underscoreLabel, queryType: .svcb, carriesNonce: false))
        let unknown = Data(#"{"reason":"underscoreLabel","queryType":"svcb","carriesNonce":false,"nameClass":"other"}"#.utf8)
        #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeQuestionReject.self, from: unknown) }
    }

    @Test("only a strictly valid DNS-SD domain-enumeration PTR without the lookup nonce is non-critical", arguments: [false, true])
    func serviceDiscoveryProbes(ipv6: Bool) throws {
        let owner = try NetworkSpikeNonce(hex: "0123456789abcdee").label  // the case owner, as published
        func observe(_ dns: Data) -> NetworkSpikePacketObservation { fixture().observe(packet(ipv6: ipv6, dns: dns)) }
        for prefix in ["b", "db", "r", "dr", "lb", "LB"] {
            let probe = observe(query(12, domain: prefix + "._dns-sd._UDP." + owner + ".a.test"))
            #expect(probe.result == .ignored(.serviceDiscovery) && probe.targetsFixture && probe.questionReject == nil)
            var counts = NetworkSpikeFixtureCounts()
            try counts.account(probe)
            #expect(counts.criticalFixtureRejects == 0 && counts.ignored[.serviceDiscovery] == 1 && !counts.invalidatesCase)
            #expect(try JSONDecoder().decode(NetworkSpikeFixtureCounts.self, from: try JSONEncoder().encode(counts)) == counts)
        }
        var edns = Array(query(12, domain: "lb._dns-sd._udp.a.test")); edns[11] = 1
        edns += [0] + word(41) + word(1232) + [0, 0, 0, 0] + word(0)
        #expect(observe(Data(edns)).result == .ignored(.serviceDiscovery))
        let critical: [Data] = [
            query(12, domain: "lb._dns-sd._udp." + nonce.label + ".a.test"),  // carries the lookup nonce
            query(12, domain: "lb._dns-sd._udp"),                            // empty domain
            query(12, domain: "x._dns-sd._udp.a.test"),                      // not an enumeration prefix
            query(12, domain: "_http._tcp.a.test"),                          // service browse, not enumeration
            query(12, domain: "lb._udp._dns-sd.a.test"),                     // labels out of order
            query(12, domain: "lb._dns-sd._udp._x.a.test"),                  // underscore in the domain
            query(12, domain: "lb._dns-sd._udp.pr*be.a.test"),               // invalid domain label
            query(1, domain: "lb._dns-sd._udp.a.test"),                      // not PTR
            query(64, domain: "_dns.resolver.arpa"),
        ]
        for dns in critical { #expect(observe(dns).result == .ignored(.dnsQuestion)) }
        let valid = Array(query(12, domain: "lb._dns-sd._udp.a.test"))
        var chaos = valid; chaos[chaos.count - 1] = 3                      // class CH
        var response = valid; response[2] |= 0x80                          // QR set
        var twoQuestions = valid; twoQuestions[5] = 2
        var compressed = valid; compressed[12] = 0xc0
        var badOPT = valid; badOPT[11] = 1; badOPT += [0] + word(41) + word(1232) + [0, 0, 0, 0] + word(4)
        for dns in [chaos, response, twoQuestions, compressed, badOPT, valid + [0], Array(valid.dropLast())] {
            #expect(observe(Data(dns)).result == .ignored(.dnsQuestion))
        }
        // Envelope checks still come first: a corrupted checksum stays critical.
        var corrupted = Array(packet(ipv6: ipv6, dns: query(12, domain: "lb._dns-sd._udp.a.test")))
        corrupted[corrupted.count - 1] ^= 0xff
        #expect(fixture().observe(Data(corrupted)).result == .ignored(.checksum))
    }

    @Test("question reject buckets are bounded, survive delta and sum, and decode only within the critical count")
    func questionRejectBounds() throws {
        var counts = NetworkSpikeFixtureCounts()
        var made = 0
        outer: for reason in NetworkSpikeQuestionReject.Reason.allCases {
            for type in NetworkSpikeQuestionReject.QueryType.allCases {
                let reject = NetworkSpikeQuestionReject(reason: reason, queryType: type, carriesNonce: false)
                try counts.account(.init(result: .ignored(.dnsQuestion), targetsFixture: true, questionReject: reject))
                made += 1
                if made == NetworkSpikeFixtureCounts.maximumQuestionRejectBuckets + 3 { break outer }
            }
        }
        #expect(counts.questionRejects.count == NetworkSpikeFixtureCounts.maximumQuestionRejectBuckets)
        #expect(counts.questionRejectOverflow == 3 && counts.criticalFixtureRejects == UInt32(made))
        let round = try JSONDecoder().decode(NetworkSpikeFixtureCounts.self, from: JSONEncoder().encode(counts))
        #expect(round == counts)
        #expect(try counts.delta(from: NetworkSpikeFixtureCounts()) == counts)
        #expect(try counts.delta(from: counts).questionRejects.isEmpty)
        #expect(try NetworkSpikeFixtureCounts().adding(counts) == counts)
        // A bucket total above the critical count is refused.
        let inflated = String(decoding: try JSONEncoder().encode(counts), as: UTF8.self)
            .replacingOccurrences(of: "\"questionRejectOverflow\":3", with: "\"questionRejectOverflow\":300")
        #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeFixtureCounts.self, from: Data(inflated.utf8)) }
        // Records without the new keys still decode.
        let plain = try JSONEncoder().encode(NetworkSpikeFixtureCounts())
        #expect(try JSONDecoder().decode(NetworkSpikeFixtureCounts.self, from: plain) == NetworkSpikeFixtureCounts())
    }

    @Test("every ignored reason is counted; critical fixture rejections invalidate a case")
    func rejectionAccounting() throws {
        var counts = NetworkSpikeFixtureCounts()
        for reason in NetworkSpikePacketIgnore.allCases {
            let observation = NetworkSpikePacketObservation(result: .ignored(reason), targetsFixture: false)
            try counts.account(observation)
        }
        #expect(!counts.invalidatesCase)
        #expect(NetworkSpikePacketIgnore.allCases.allSatisfy { counts.ignored[$0] == 1 })
        for reason in [NetworkSpikePacketIgnore.checksum, .ipHeader, .fragmented, .dnsQuestion, .transport] {
            var targeted = NetworkSpikeFixtureCounts()
            try targeted.account(NetworkSpikePacketObservation(result: .ignored(reason), targetsFixture: true))
            #expect(targeted.criticalFixtureRejects == 1 && targeted.invalidatesCase)
            let report = try NetworkSpikeRecord(caseID: .serverSilent, method: .getaddrinfo, confidence: .measured,
                observation: .timeout, macOSBuild: .init("25G229"), elapsedMilliseconds: 100,
                capture: .init(), fixture: targeted)
            #expect(report.disposition == .inconclusive)
            #expect(try JSONDecoder().decode(NetworkSpikeRecord.self, from: JSONEncoder().encode(report)) == report)
        }
        try counts.account(fixture().observe(packet(ipv6: false)))
        try counts.account(fixture().observe(packet(ipv6: true, tcp: true)))
        #expect(counts.udpQueries == 1 && counts.tcpSYNs == 1)
        let object = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(counts)) as? [String: Any])
        let ignored = try #require(object["ignored"] as? [String: Any])
        #expect(Set(ignored.keys) == Set(NetworkSpikePacketIgnore.allCases.map(\.rawValue)))
    }

    @Test("destination recognition survives malformed IP headers and bad checksums", arguments: [false, true])
    func rejectsCannotMasqueradeAsSilence(ipv6: Bool) {
        var b = Array(packet(ipv6: ipv6)); b[b.count - 1] ^= 1
        let corrupt = fixture().observe(Data(b))
        #expect(corrupt.targetsFixture && corrupt.result == .ignored(.checksum))
        b = Array(packet(ipv6: ipv6)); b[4] = 0
        let badHeader = fixture().observe(Data(b))
        #expect(badHeader.targetsFixture && badHeader.result == .ignored(.ipHeader))
        b = Array(packet(ipv6: ipv6)); b[ipv6 ? 43 : 23] ^= 1
        #expect(!fixture().observe(Data(b)).targetsFixture)
    }

    @Test("a configured second server on one descriptor receives silence without racing the first fixture", arguments: [false, true])
    func secondSilentEndpoint(ipv6: Bool) throws {
        let first = fixture()
        let second = NetworkSpikeTunnelDNS(nonce: nonce, zone: .a, server: .second, mode: .silent)
        let input = packet(ipv6: ipv6, server: .second)
        #expect(first.observe(input).result == .ignored(.destination))
        let observation = NetworkSpikeTunnelDNS.observe(input, fixtures: [first, second])
        #expect(observation.targetsFixture)
        #expect(observation.result == .udpQuery(type: 1, response: nil))
        var counts = NetworkSpikeFixtureCounts()
        try counts.account(observation)
        #expect(counts.udpQueries == 1 && !counts.invalidatesCase)
        #expect(NetworkSpikeInterpretation.disposition(outcome: .temporaryFailure, receipts: counts.udpQueries,
            matched: 0, prerequisites: true, captureCovered: true, requiresCoverage: true) == .observed)
    }

    @Test("embedded dot octets do not forge domain or control label boundaries")
    func embeddedDot() {
        let owner = "n1122334455667788"
        let bytes = Data([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            + Data([17]) + Data(nonce.label.utf8)
            + Data([UInt8(("probe." + owner + ".a.test").utf8.count)]) + Data(("probe." + owner + ".a.test").utf8)
            + Data([0, 0, 1, 0, 1])
        #expect(NetworkSpikeCapturedPacket.classify(packet(ipv6: false, dns: bytes), link: .loop,
            nonce: nonce, matchDomains: [owner + ".a.test"]) == .otherUDP)
    }

    @Test("absolute lookup names carry the same wire labels the capture and fixture match")
    func absoluteNames() throws {
        let owner = try NetworkSpikeNonce(hex: "1122334455667788")
        for (kind, expected) in [(NetworkSpikeLookupName.base, NetworkSpikeCaptureObservation.matchedUDP), (.unmatched, .controlUDP)] {
            let request = try NetworkSpikeLookupRequest(owner: owner, query: nonce, name: kind, method: .getaddrinfo)
            #expect(request.queryName == request.hostname + "." && request.queryName.hasSuffix(".a.test."))
            // The trailing dot is the root label, encoded as the terminating zero.
            #expect(name(request.queryName) == name(request.hostname))
            #expect(NetworkSpikeCapturedPacket.classify(packet(ipv6: false, dns: query(domain: request.queryName)), link: .loop,
                nonce: nonce, matchDomains: [owner.label + ".a.test"]) == expected)
        }
        let short = try NetworkSpikeLookupRequest(owner: owner, query: nonce, name: .short, method: .getaddrinfo)
        #expect(short.queryName == nonce.label)
        let request = try NetworkSpikeLookupRequest(owner: owner, query: nonce, name: .base, method: .getaddrinfo)
        let observation = NetworkSpikeTunnelDNS(nonce: nonce, zone: .a, server: .second, mode: .positive)
            .observe(packet(ipv6: true, dns: query(domain: request.queryName), server: .second))
        guard case .udpQuery(type: 1, response: .some) = observation.result else { Issue.record("fixture did not answer the absolute name"); return }
        #expect(observation.targetsFixture)
    }

    @Test("a capture tracking several nonces matches each of them and nothing else")
    func trackedNonces() throws {
        let owner = try NetworkSpikeNonce(hex: "1122334455667788")
        let (first, second, foreign) = (try NetworkSpikeNonce(hex: "00000000000000a1"), try NetworkSpikeNonce(hex: "00000000000000a2"),
                                        try NetworkSpikeNonce(hex: "00000000000000a3"))
        func classify(_ query: NetworkSpikeNonce) throws -> NetworkSpikeCaptureObservation {
            let request = try NetworkSpikeLookupRequest(owner: owner, query: query, name: .base, method: .getaddrinfo)
            return NetworkSpikeCapturedPacket.classify(packet(ipv6: false, dns: self.query(domain: request.queryName)), link: .loop,
                nonces: [nonce, first, second], matchDomains: [owner.label + ".a.test"])
        }
        #expect(try classify(first) == .matchedUDP && classify(second) == .matchedUDP && classify(nonce) == .matchedUDP)
        #expect(try classify(foreign) == .otherUDP)
    }

    @Test("attributed classification names the matched nonce, and only for matched or control questions")
    func attributedNonce() throws {
        let owner = try NetworkSpikeNonce(hex: "1122334455667788")
        let (first, second) = (try NetworkSpikeNonce(hex: "00000000000000b1"), try NetworkSpikeNonce(hex: "00000000000000b2"))
        func classify(_ query: NetworkSpikeNonce, _ name: NetworkSpikeLookupName = .base) throws
            -> (observation: NetworkSpikeCaptureObservation, nonce: NetworkSpikeNonce?) {
            let request = try NetworkSpikeLookupRequest(owner: owner, query: query, name: name, method: .getaddrinfo)
            return NetworkSpikeCapturedPacket.classifyAttributed(packet(ipv6: false, dns: self.query(domain: request.queryName)), link: .loop,
                nonces: [first, second], matchDomains: [owner.label + ".a.test"])
        }
        #expect(try classify(second).nonce == second && classify(second).observation == .matchedUDP)
        #expect(try classify(first, .unmatched).nonce == first && classify(first, .unmatched).observation == .controlUDP)
        #expect(try classify(try NetworkSpikeNonce(hex: "00000000000000b3")).nonce == nil)
    }

    @Test("question classification reports the QTYPE of A and AAAA questions and the fixture destination")
    func questionType() throws {
        let owner = try NetworkSpikeNonce(hex: "1122334455667788"), query = try NetworkSpikeNonce(hex: "00000000000000c1")
        let request = try NetworkSpikeLookupRequest(owner: owner, query: query, name: .base, method: .dscacheutil)
        for (type, ipv6) in [(UInt16(1), false), (28, false), (1, true), (28, true)] {
            let result = NetworkSpikeCapturedPacket.classifyQuestion(packet(ipv6: ipv6, dns: self.query(type, domain: request.queryName)),
                link: .loop, nonces: [query], matchDomains: [owner.label + ".a.test"])
            #expect(result.observation == .matchedUDP && result.nonce == query && result.questionType == type)
            let elsewhere = NetworkSpikeCapturedPacket.classifyQuestion(packet(ipv6: false, dns: self.query(type, domain: request.queryName),
                destination: [198, 51, 100, 9]), link: .loop, nonces: [query], matchDomains: [owner.label + ".a.test"])
            #expect(elsewhere.observation == .matchedUDPElsewhere && elsewhere.questionType == type)
        }
        // A truncated question carries no QTYPE; the attributed form is unchanged.
        let short = Data(self.query(28, domain: request.queryName).dropLast(4))
        #expect(NetworkSpikeCapturedPacket.classifyQuestion(packet(ipv6: false, dns: short), link: .loop, nonces: [query],
                                                            matchDomains: [owner.label + ".a.test"]).questionType == nil)
        let attributed = NetworkSpikeCapturedPacket.classifyAttributed(packet(ipv6: false, dns: self.query(28, domain: request.queryName)),
            link: .loop, nonces: [query], matchDomains: [owner.label + ".a.test"])
        #expect(attributed.observation == .matchedUDP && attributed.nonce == query)
    }

    @Test("interleaved matched, control and other questions keep independent counts")
    func interleavedPhysicalQuestions() {
        let domain = "n1122334455667788.a.test"
        let names = [nonce.label + ".probe." + domain, nonce.label + ".unmatched.a.test",
                     nonce.label + ".probe.foreign.test", nonce.label + ".probe." + domain,
                     nonce.label + ".unmatched.a.test", nonce.label + ".probe." + domain + ".foreign.test"]
        let observations = names.map {
            NetworkSpikeCapturedPacket.classify(packet(ipv6: false, dns: query(domain: $0)),
                link: .loop, nonce: nonce, matchDomains: [domain])
        }
        #expect(observations == [.matchedUDP, .controlUDP, .otherUDP, .matchedUDP, .controlUDP, .otherUDP])
    }

    @Test("physical capture matches nonce queries and treats every destination-53 SYN as ambiguous", arguments: [false, true])
    func physicalCapture(ipv6: Bool) {
        #expect(NetworkSpikeCapturedPacket.classify(packet(ipv6: ipv6), link: .loop, nonce: nonce) == .matchedUDP)
        let null = Data([ipv6 ? UInt8(30) : 2, 0, 0, 0]) + packet(ipv6: ipv6).dropFirst(4)
        #expect(NetworkSpikeCapturedPacket.classify(null, link: .null, nonce: nonce) == .matchedUDP)
        #expect(NetworkSpikeCapturedPacket.classify(Data(packet(ipv6: ipv6).dropFirst(4)), link: .raw, nonce: nonce) == .matchedUDP)
        for flags in [UInt8(2), 0x12, 0xc2] {
            #expect(NetworkSpikeCapturedPacket.classify(packet(ipv6: ipv6, tcp: true, tcpFlags: flags), link: .loop, nonce: nonce) == .tcpSYN)
        }
        #expect(NetworkSpikeCapturedPacket.classify(packet(ipv6: ipv6, tcp: true, tcpFlags: 0x10), link: .loop, nonce: nonce) == .unrelated)
        #expect(NetworkSpikeCapturedPacket.classify(packet(ipv6: ipv6, dns: query(domain: "foreign.test")), link: .loop, nonce: nonce) == .otherUDP)
        // Physical checksum offload may leave invalid checksums at capture.
        // Attribution still follows the query nonce, not a checksum verdict.
        var offloaded = Array(packet(ipv6: ipv6)); offloaded[ipv6 ? 50 : 30] ^= 1
        #expect(NetworkSpikeCapturedPacket.classify(Data(offloaded), link: .loop, nonce: nonce) == .matchedUDP)
    }

    @Test("matched queries are split by whether they target a fixture server", arguments: [false, true])
    func matchedDestination(ipv6: Bool) throws {
        for server in [NetworkSpikeDNSServer.first, .second] {
            #expect(NetworkSpikeCapturedPacket.classify(packet(ipv6: ipv6, server: server), link: .loop, nonce: nonce) == .matchedUDP)
        }
        // Documentation addresses that are not fixture servers, including a
        // neighbour of each server address.
        let elsewhere: [[UInt8]] = ipv6
            ? [[0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [0x55], [0x20, 1, 0x0d, 0xb9] + Array(repeating: 0, count: 11) + [0x53]]
            : [[203, 0, 113, 52], [198, 51, 100, 54], [192, 0, 2, 53]]
        for address in elsewhere {
            #expect(NetworkSpikeCapturedPacket.classify(packet(ipv6: ipv6, destination: address), link: .loop, nonce: nonce) == .matchedUDPElsewhere)
            // Destination never affects unmatched or control questions.
            #expect(NetworkSpikeCapturedPacket.classify(packet(ipv6: ipv6, dns: query(domain: "foreign.test"), destination: address),
                link: .loop, nonce: nonce) == .otherUDP)
        }
        let counts = try NetworkSpikeCaptureCounts(matchedPhysicalUDPQueries: 3, matchedElsewherePhysicalUDPQueries: 3)
        #expect(counts.matchedElsewherePhysicalUDPQueries == 3 && !counts.invalidatesCase)
        #expect(throws: NetworkSpikeValidationError.count) {
            try NetworkSpikeCaptureCounts(matchedPhysicalUDPQueries: 1, matchedElsewherePhysicalUDPQueries: 2)
        }
        // A record written before the counter existed decodes as unknown, not zero.
        let legacy = #"{"matchedPhysicalUDPQueries":2,"controlPhysicalUDPQueries":0,"otherPhysicalUDPQueries":0,"physicalTCPSYNs":0,"#
            + #""ownedTunnelTCPSYNs":0,"droppedPackets":0,"uninspectablePackets":0,"interfaceSetChanged":false}"#
        let decoded = try JSONDecoder().decode(NetworkSpikeCaptureCounts.self, from: Data(legacy.utf8))
        #expect(decoded.matchedPhysicalUDPQueries == 2 && decoded.matchedElsewherePhysicalUDPQueries == nil)
        let current = try JSONDecoder().decode(NetworkSpikeCaptureCounts.self, from: JSONEncoder().encode(counts))
        #expect(current.matchedElsewherePhysicalUDPQueries == 3)
    }

    @Test("Ethernet and bounded VLAN headers locate the same question", arguments: [false, true])
    func ethernetCapture(ipv6: Bool) {
        let ip = Array(packet(ipv6: ipv6).dropFirst(4))
        let etherType: [UInt8] = ipv6 ? [0x86, 0xdd] : [0x08, 0]
        for tags in 0...2 {
            var header = [UInt8](repeating: 0, count: 12)
            if tags == 0 { header += etherType }
            else {
                header += [0x81, 0]
                for tag in 0..<tags { header += [0, UInt8(tag)] + (tag == tags - 1 ? etherType : [0x81, 0]) }
            }
            #expect(NetworkSpikeCapturedPacket.classify(Data(header + ip), link: .ethernet, nonce: nonce) == .matchedUDP)
        }
        #expect(NetworkSpikeCapturedPacket.classify(Data(repeating: 0, count: 13), link: .ethernet, nonce: nonce) == .uninspectable)
    }

    @Test("truncated EDNS tails cannot hide a readable nonce; fragmented capture invalidates quality")
    func captureTruncationAndFragments() throws {
        var dns = Array(query()); dns[11] = 1
        dns += [0, 0, 41, 16, 0, 0, 0, 0, 0] + word(1504) + word(12) + word(1500) + Array(repeating: 0, count: 1500)
        let large = packet(ipv6: false, dns: Data(dns))
        #expect(NetworkSpikeCapturedPacket.classify(Data(large.prefix(100)), link: .loop, nonce: nonce) == .matchedUDP)
        #expect(NetworkSpikeCapturedPacket.classify(Data(large.prefix(55)), link: .loop, nonce: nonce) == .uninspectable)
        var fragmented = Array(packet(ipv6: false)); fragmented[10] |= 0x20
        #expect(NetworkSpikeCapturedPacket.classify(Data(fragmented), link: .loop, nonce: nonce) == .uninspectable)
        let counts = try NetworkSpikeCaptureCounts(uninspectablePackets: 1)
        #expect(counts.invalidatesCase)
    }

    @Test("bounded IPv6 extension headers are traversed without reassembly")
    func captureExtensions() {
        var b = Array(packet(ipv6: true)); b[10] = 0
        b.replaceSubrange(8..<10, with: word(readWord(b, 8) + 8))
        b.insert(contentsOf: [17, 0, 0, 0, 0, 0, 0, 0], at: 44)
        #expect(NetworkSpikeCapturedPacket.classify(Data(b), link: .loop, nonce: nonce) == .matchedUDP)
        b[45] = 255
        #expect(NetworkSpikeCapturedPacket.classify(Data(b), link: .loop, nonce: nonce) == .uninspectable)
    }
}
