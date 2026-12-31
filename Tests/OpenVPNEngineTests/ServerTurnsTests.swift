import Testing
import VPNCore
@testable import OpenVPNEngine

@Suite("The order of an import's servers")
struct ServerTurnsTests {
    private func server(_ host: String, _ transport: OpenVPN.Transport = .udp) throws -> OpenVPNSettings.Server {
        .init(endpoint: try VPNEndpoint(host: host, port: 1_194), transport: transport)
    }

    /// All steps, with each name's addresses by the last number.
    private func steps(_ servers: [OpenVPNSettings.Server], _ names: [String: [Int]]) -> [String] {
        var turns = ServerTurns(servers), steps: [String] = []
        while let step = turns.next() {
            switch step {
            case .lookUp(let host):
                steps.append("? \(host)")
                turns.found((names[host] ?? []).compactMap { IPAddressLiteral(rawValue: "192.0.2.\($0)") }, for: host)
            case .connect(let server, let address):
                steps.append("\(server.transport.rawValue) \(server.endpoint.host) \(address.rawValue)")
            }
        }
        #expect(!turns.mayHaveMore)
        return steps
    }

    @Test func firstEachServerAndThenTheirOtherAddresses() throws {
        let servers = try [server("a.example.com"), server("a.example.com", .tcp), server("b.example.com"), server("c.example.com")]
        #expect(steps(servers, ["a.example.com": [1, 2], "c.example.com": [5, 6, 7]]) == [
            "? a.example.com", "udp a.example.com 192.0.2.1", "tcp-client a.example.com 192.0.2.1", "? b.example.com",
            "? c.example.com", "udp c.example.com 192.0.2.5",
            "udp a.example.com 192.0.2.2", "tcp-client a.example.com 192.0.2.2", "udp c.example.com 192.0.2.6",
            "udp c.example.com 192.0.2.7",
        ])
    }

    @Test func withoutAServerOrAnAddressNothingIsTried() throws {
        #expect(steps([], [:]) == [])
        #expect(steps([try server("a.example.com")], [:]) == ["? a.example.com"])
    }

    @Test func oneServerWithOneAddressHasNoMore() throws {
        var turns = ServerTurns([try server("a.example.com")])
        #expect(turns.mayHaveMore)
        _ = turns.next()
        turns.found([try #require(IPAddressLiteral(rawValue: "192.0.2.1"))], for: "a.example.com")
        #expect(turns.mayHaveMore)
        _ = turns.next()
        #expect(!turns.mayHaveMore)
    }
}
