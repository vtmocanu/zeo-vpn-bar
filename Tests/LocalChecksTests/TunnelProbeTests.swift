import Darwin
import Testing
import VPNCore
@testable import LocalChecks

/// The loopback interface stands in for the tunnel.
@Suite("what a connection's DNS servers and its tunnel say")
struct TunnelProbeTests {
    private static func probe(_ servers: [String], port: UInt16) throws -> TunnelProbe {
        let path = try #require(TunnelPath(interfaceName: "lo0"))
        let domain = try #require(DNSDomain(rawValue: "corp.example"))
        var probe = try #require(TunnelProbe(path: path, servers: servers.map { try address($0) }, domain: domain))
        probe.port = port
        return probe
    }

    private static func header(_ id: UInt16, code: UInt8 = 0, isResponse: Bool = true) -> [UInt8] {
        [UInt8(id >> 8), UInt8(id & 0xFF), isResponse ? 0x81 : 0x01, 0x80 | code] + [UInt8](repeating: 0, count: 8)
    }

    @Test("any answer counts, also an error", arguments: [UInt8(0), 2, 3, 5])
    func anyAnswer(code: UInt8) async throws {
        let responder = try LocalResponder { [Self.header($0, code: code)] }
        #expect(await (try Self.probe([loopback], port: responder.port)).ask() == .answered)
        // One question: the start of authority of the VPN's domain.
        let query = await responder.received
        let name: [UInt8] = [4] + Array("corp".utf8) + [7] + Array("example".utf8) + [0]
        #expect(Array(query.dropFirst(2)) == [0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0] + name + [0, 6, 0, 1])
    }

    @Test("what is no answer to the question is passed over")
    func otherDatagrams() async throws {
        let noise = try LocalResponder { id in
            [Self.header(id ^ 1), Self.header(id, isResponse: false), Array(Self.header(id).dropLast()), Self.header(id) + [UInt8](repeating: 0, count: 501)]
        }
        #expect(await (try Self.probe([loopback], port: noise.port)).ask(within: .milliseconds(300)) == .silent)
        let late = try LocalResponder { [Self.header($0 ^ 1), Self.header($0)] }
        #expect(await (try Self.probe([loopback], port: late.port)).ask() == .answered)
    }

    @Test("a silent server gets its whole time, also when its port is closed")
    func silence() async throws {
        let silent = try LocalSocket(type: SOCK_DGRAM)
        let clock = ContinuousClock()
        let probe = try Self.probe([loopback], port: silent.port)
        let waited = await clock.measure {
            #expect(await probe.ask(within: .milliseconds(200)) == .silent)
        }
        #expect(waited >= .milliseconds(200))
        let closed = try Self.probe([loopback], port: try LocalSocket(type: SOCK_DGRAM).port)
        let refused = await clock.measure {
            #expect(await closed.ask(within: .milliseconds(200)) == .silent)
        }
        #expect(refused >= .milliseconds(200))
    }

    @Test("a flood of other datagrams ends the round and says nothing")
    func flood() async throws {
        let noise = try LocalResponder { id in Array(repeating: Self.header(id ^ 1), count: ResolverQuery.maximumDatagrams) }
        #expect(await (try Self.probe([loopback], port: noise.port)).ask(within: .seconds(30)) == .notAsked)
    }

    @Test("a cancelled round ends at once")
    func cancelled() async throws {
        let silent = try LocalSocket(type: SOCK_DGRAM)
        let probe = try Self.probe([loopback], port: silent.port)
        let round = Task { await probe.ask(within: .seconds(600)) }
        round.cancel()
        #expect(await round.value == .notAsked)
    }

    /// The loopback interface has no way to such an address.
    @Test("a question that could not be sent says nothing about the server, also next to a silent one")
    func notSent() async throws {
        let silent = try LocalSocket(type: SOCK_DGRAM)
        #expect(await (try Self.probe(["192.0.2.53"], port: silent.port)).ask(within: .milliseconds(200)) == .notAsked)
        #expect(await (try Self.probe([loopback, "192.0.2.53"], port: silent.port)).ask(within: .milliseconds(200)) == .notAsked)
        // An answer still is one.
        let responder = try LocalResponder { [Self.header($0)] }
        #expect(await (try Self.probe(["192.0.2.53", loopback], port: responder.port)).ask() == .answered)
    }

    /// The question is held back for longer than a server has to answer.
    @Test("a question that is sent late still gets its whole time; one that is refused late says nothing", arguments: [true, false])
    func late(isSent: Bool) async throws {
        let silent = try LocalSocket(type: SOCK_DGRAM)
        var probe = try Self.probe([loopback], port: silent.port)
        probe.whileCurrent = { use in
            usleep(300_000)
            if isSent { use() }
            return isSent
        }
        let asked = probe
        let took = await ContinuousClock().measure {
            #expect(await asked.ask(within: .milliseconds(200)) == (isSent ? .silent : .notAsked))
        }
        #expect(took >= .milliseconds(isSent ? 500 : 300))
    }

    @Test("without an IPv4 server there is nothing to ask")
    func noServer() throws {
        let path = try #require(TunnelPath(interfaceName: "lo0"))
        let domain = try #require(DNSDomain(rawValue: "corp.example"))
        #expect(TunnelProbe(path: path, servers: [], domain: domain) == nil)
        #expect(TunnelProbe(path: path, servers: [try address("::1")], domain: domain) == nil)
    }

    @Test("the count of received packets grows with what comes in")
    func packets() async throws {
        let responder = try LocalResponder { [Self.header($0)] }
        let probe = try Self.probe([loopback], port: responder.port)
        let before = try #require(probe.packets())
        #expect(await probe.ask() == .answered)
        #expect(probe.isPresent)
        // The question and its answer.
        let after = try #require(probe.packets())
        #expect(after.received >= before.received + 2 && after.sent >= before.sent + 2)
        #expect(InterfaceCounter.packets(interfaceIndex: 0) == nil)
        #expect(InterfaceCounter.packets(interfaceIndex: 65_000) == nil)
    }
}
