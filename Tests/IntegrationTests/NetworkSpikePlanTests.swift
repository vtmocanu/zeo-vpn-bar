import Foundation
import PrivilegedLaneProtocol
import Testing

struct NetworkSpikePlanTests {
    @Test("matrix dispatches every executable case once and keeps the excluded primary candidate inferred")
    func coverageAndMethods() throws {
        let cases = NetworkSpikePlan.online + NetworkSpikePlan.offline + NetworkSpikePlan.defaults
        #expect(Set(cases).count == cases.count)
        #expect(Set(cases) == Set(NetworkSpikeCase.allCases).subtracting([.overridePrimary]))
        #expect(Set(cases.map(\.measurement)) == Set(NetworkSpikeMeasurement.allCases))
        #expect(NetworkSpikePlan.offline == [.dnsOnlyOffline, .dnsWithIPv4Offline])
        #expect(NetworkSpikePlan.defaults == [.emptyMatchDefault, .unmatchedDefault])
        for caseID in cases {
            for method in NetworkSpikePlan.methods(for: caseID) {
                let value = try NetworkSpikeCaseRequest(caseID: caseID, method: method, uid: 501, gid: 20)
                #expect(try NetworkSpikeWorkerMessage.decode(NetworkSpikeWorkerMessage.runCase(value).frame()) == .runCase(value))
            }
        }
        #expect(throws: NetworkSpikeValidationError.schema) {
            try NetworkSpikeCaseRequest(caseID: .helperKill, method: .getaddrinfo, uid: 501, gid: 20)
        }
        for (uid, gid) in [(UInt32(0), UInt32(0)), (34_000, 20), (501, 0)] {
            #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeCaseRequest(caseID: .serverSilent, method: .getaddrinfo, uid: uid, gid: gid) }
        }
    }

    @Test("resolver publication requires domain and server in the same block and exact search names")
    func publication() {
        let text = """
        resolver #1
          domain   : a.test
          nameserver[0] : 198.51.100.53
          search domain[0] : lab.a.test
        resolver #2
          domain : b.test
          nameserver[0] : 203.0.113.53
        resolver #3
          domain : lab.a.test
          nameserver[0] : 2001:db8::54
        """
        let snapshot = NetworkSpikeResolverSnapshot(text)
        #expect(snapshot.contains(domain: "a.test", server: "198.51.100.53"))
        #expect(!snapshot.contains(domain: "a.test", server: "203.0.113.53"))
        #expect(snapshot.contains(domain: "lab.a.test", server: "2001:db8::54"))
        #expect(snapshot.contains(domain: nil, server: "198.51.100.53"))
        #expect(!snapshot.contains(domain: nil, server: "198.51.100.5"))
        #expect(snapshot.searches("lab.a.test"))
        #expect(!snapshot.searches("a.test"))
    }

    @Test("receipt deltas isolate repeated lookup windows and refuse decreasing counters")
    func receiptDeltas() throws {
        var counts = NetworkSpikeFixtureCounts()
        try counts.account(.init(result: .udpQuery(type: 1, response: nil), targetsFixture: true))
        let first = counts
        try counts.account(.init(result: .tcpSYN, targetsFixture: true))
        let delta = try counts.delta(from: first)
        #expect(delta.udpQueries == 0 && delta.tcpSYNs == 1)
        #expect(try first.adding(delta) == counts)
        #expect(throws: NetworkSpikeValidationError.count) { try first.delta(from: counts) }
    }
}
