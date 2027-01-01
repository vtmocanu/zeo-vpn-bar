import Foundation
import PrivilegedLaneProtocol
import Testing

/// What PRD #138's root case and its stand-in gateway tell each other.
@Suite struct WebsiteCheckServersTests {
    private typealias Server = WebsiteCheckServers.Server

    private func isValid(_ servers: Server...) -> Bool { WebsiteCheckServers(servers).isValid }

    @Test func onlyTheCasesOwnAddressesAndNames() {
        #expect(isValid(Server(.page, at: "198.51.100.31", name: "page-1.example.test", issuer: "http://203.0.113.41/issuer",
                               state: "http://203.0.113.42/state", list: "http://203.0.113.43/list")))
        #expect(isValid(Server(.silent, at: "192.0.2.200", name: "a.example.test"), Server(.silent, at: "198.51.100.32", name: "a.example.test")))
        #expect(!isValid() && !isValid(Server(.page, at: "198.51.100.31", name: "a.example.test"), Server(.silent, at: "198.51.100.31", name: "b.example.test")))
        for address in ["192.0.2.53", "198.51.100", "198.51.100.031", "198.51.100.31.", "198.51.100.256", "", "page.example.test"] {
            #expect(!isValid(Server(.page, at: address, name: "a.example.test")))
        }
        for name in ["", ".example.test", "example.test", "a.example.org", "a.b.example.test", "A.example.test", String(repeating: "a", count: 41) + ".example.test"] {
            #expect(!isValid(Server(.page, at: "198.51.100.31", name: name)))
        }
        for fetch in ["", "http://192.0.2.53/issuer", "https://203.0.113.41/issuer", "http://a.example.test/issuer", "http://203.0.113.41", "http://203.0.113.41/",
                      "http://203.0.113.41/a/b", "http://203.0.113.41:80/a"] {
            #expect(!isValid(Server(.page, at: "198.51.100.31", name: "a.example.test", state: fetch)))
        }
        let many = (1...9).map { Server(.silent, at: "198.51.100.\($0)", name: "a.example.test") }
        #expect(WebsiteCheckServers(Array(many.prefix(8))).isValid && !WebsiteCheckServers(many).isValid)
    }

    @Test func everyReportFitsIntoOneMessage() throws {
        // Quotes and other signs would need more room than they take.
        for detail in [String(repeating: "\"", count: 300), String(repeating: "\u{1}", count: 300), String(repeating: "a", count: 300)] {
            for event in WebsiteCheckReport.Event.allCases {
                let report = WebsiteCheckReport(address: "198.51.100.200", event: event, detail: detail, taken: .max)
                let message = try LaneMessage(kind: .progress, body: JSONEncoder().encode(report))
                #expect(try JSONDecoder().decode(WebsiteCheckReport.self, from: message.body) == report)
            }
        }
        #expect(WebsiteCheckReport(address: "", event: .hello, detail: "page-1.example.test").detail == "page-1.example.test")
        #expect(WebsiteCheckReport(address: "", event: .refused, detail: "-12").detail == "-12")
        #expect(WebsiteCheckReport(address: "", event: .hello, detail: "pagé").detail == "pag??")
    }
}
