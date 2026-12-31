import Foundation
import ProfileStore
import Testing
import VPNCore
@testable import LocalChecks
@testable import ZeoVPNBarUI

/// PRD #48: a check and its result in words, which claim only what was seen.
@Suite("Check display")
struct CheckDisplayTests {
    typealias Check = CheckDefinition

    static func address(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }

    static func connect(_ host: String, _ expect: Check.ConnectExpectation? = .connects) throws -> Check {
        try Check(kind: .tcpConnect(try VPNEndpoint(host: host, port: 443), expect: expect))
    }

    static func ask(_ prefix: String? = nil) throws -> Check {
        let expect = try prefix.map { Check.LookupExpectation.addressWithin(try Check.prefix($0)) } ?? .anyAddress
        return try Check(kind: .resolverQuery(resolver: try address("198.51.100.53"), name: try Check.name("git.work.example.com"), expect: expect))
    }

    static func lookUp() throws -> Check {
        try Check(kind: .systemLookup(name: try Check.name("example.org"), expect: nil))
    }

    static func result(_ check: Check, _ observation: CheckObservation, _ elapsed: Duration = .milliseconds(21)) -> CheckResultDisplay {
        CheckResultDisplay(check, observation: observation, elapsed: elapsed)
    }

    @Test("each kind of check says what it tries, expects and sends where")
    func definitions() throws {
        let name = CheckDisplay(try Self.connect("example.org"))
        #expect(name.title == "Connect to example.org:443")
        #expect(name.expectation == "Expect a connection within 3 s")
        #expect(name.egress.hasPrefix("The name is looked up with this Mac's normal resolver, then a connection is opened from this Mac's current network."))
        let address = CheckDisplay(try Self.connect("2001:db8::1", .isRefused))
        #expect(address.title == "Connect to [2001:db8::1]:443")
        #expect(address.expectation == "Expect a refusal within 3 s")
        #expect(!address.egress.contains("resolver"))
        let asked = CheckDisplay(try Self.ask("198.51.100.0/24"))
        #expect(asked.title == "Ask 198.51.100.53 for git.work.example.com")
        #expect(asked.expectation == "Expect an address in 198.51.100.0/24")
        #expect(asked.egress.contains("to 198.51.100.53, port 53") && asked.egress.contains("Only IPv4 addresses"))
        #expect(CheckDisplay(try Self.ask("2001:db8::/32")).egress.contains("Only IPv6 addresses"))
        let lookUp = CheckDisplay(try Self.lookUp())
        #expect(lookUp.title == "Look up example.org" && lookUp.expectation == "No expectation, shows the result")
        #expect(lookUp.egress == "The name is sent to whichever resolver this Mac uses at that moment.")
        let scheduled = CheckDisplay(try Check(kind: Self.lookUp().kind, schedule: .one))
        #expect(scheduled.egress.hasSuffix(" It runs every minute while the app is open, also when this Mac is on another network."))
    }

    @Test("a website says what is asked for, and how")
    func website() throws {
        func display(_ typed: String, _ expect: Check.WebsiteExpectation?) throws -> CheckDisplay {
            CheckDisplay(try Check(kind: .website(try WebsiteAddress(typed), expect: expect)))
        }
        let name = try display("example.org/status", .successOrRedirect)
        #expect(name.title == "Ask for https://example.org/status" && name.expectation == "Expect success or a redirect within 3 s")
        #expect(name.egress.hasPrefix("The name is looked up") && name.egress.contains("the way this Mac uses at that moment, without a proxy.") && name.egress.contains("may contact a proxy") && !name.egress.contains("not encrypted"))
        let plain = try display("http://192.0.2.7", .success)
        #expect(plain.expectation == "Expect success within 3 s" && plain.egress.hasPrefix("The page is asked for") && plain.egress.contains("not encrypted"))
        #expect(try display("example.org", nil).expectation == "No expectation, shows the result")
        #expect(CheckForm.websiteBelongsToThisMac.hasPrefix("This check belongs to this Mac, not to a VPN."))
    }

    @Test("a website's answer in words", arguments: [
        (.answered(status: 200, redirect: nil), "Answered with status 200 · 21 ms"),
        (.answered(status: 302, redirect: .host("login.example.com")), "Answered with status 302, a redirect to login.example.com that was not followed · 21 ms"),
        (.answered(status: 302, redirect: .unnamed), "Answered with status 302, a redirect that was not followed · 21 ms"),
        (.answered(status: 503, redirect: nil), "Answered with status 503, a server error · 21 ms"),
        (.certificateNotTrusted, "The server's certificate is not trusted · 21 ms"), (.invalidResponse, "Not a valid answer · 21 ms"),
    ] as [(CheckObservation, String)])
    func websiteResult(observation: CheckObservation, text: String) throws {
        #expect(Self.result(try Check(kind: .website(try WebsiteAddress("example.org"), expect: .success)), observation).text == text)
    }

    @Test("the form keeps a website, and says why an address is refused")
    func websiteForm() throws {
        var form = CheckForm(schedule: .one)
        form.subject = .website
        #expect(form.canNotify)
        form.website = " example.org/status "
        let check = try form.definition()
        #expect(check.kind == .website(try WebsiteAddress("https://example.org/status"), expect: .successOrRedirect))
        #expect(CheckForm(check).website == "https://example.org/status" && CheckForm(check).subject == .website)
        for (typed, word) in [("", "address of a page"), ("me:secret@example.org", "password"), ("example.org/?a=b", "?"), ("224.0.0.1", "cannot go")] {
            form.website = typed
            do throws(CheckForm.Problem) {
                _ = try form.definition()
                Issue.record("\(typed) was taken")
            } catch {
                #expect(error.field == .website && error.text.contains(word), "\(typed)")
            }
        }
        form.websiteExpectation = nil
        #expect(!form.canNotify)
    }

    @Test("a result has the mark of its verdict, or none without an expectation")
    func marks() throws {
        let connected = CheckObservation.connected(try Self.address("192.0.2.1"))
        #expect(Self.result(try Self.connect("example.org"), connected).mark == .pass)
        #expect(Self.result(try Self.connect("example.org", .isRefused), connected).mark == .failed)
        #expect(Self.result(try Self.connect("example.org", nil), connected).mark == .observed)
        #expect(Self.result(try Self.connect("example.org"), connected).text == "Connected to 192.0.2.1 · 21 ms")
    }

    @Test("refused and timed out read as the page needs them")
    func failures() throws {
        let check = try Self.connect("example.org")
        #expect(Self.result(check, .refused(candidates: 1)).text == "Refused · 21 ms")
        #expect(Self.result(check, .refused(candidates: 3)).text == "Refused by all 3 addresses returned during this check · 21 ms")
        #expect(Self.result(check, .timedOut, .seconds(3)).text == "Timed out after 3 s")
    }

    @Test("a cause that cannot be known is left open, and is never called refused")
    func unknownCause() throws {
        for (check, observation) in [(try Self.connect("example.org"), CheckObservation.notConnected), (try Self.ask(), .notSent)] {
            let shown = Self.result(check, observation)
            #expect(!shown.text.lowercased().contains("refused"))
            #expect(try #require(shown.detail).contains("cannot be told apart"))
        }
    }

    @Test("no address names the family that was asked for, and does not deny the name")
    func noAddress() throws {
        let asked = Self.result(try Self.ask(), .noAddress)
        #expect(asked.text == "No IPv4 address returned · 21 ms")
        #expect(try #require(asked.detail).contains("Only IPv4"))
        #expect(Self.result(try Self.ask("2001:db8::/32"), .noAddress).text.contains("No IPv6 address"))
        let system = Self.result(try Self.lookUp(), .noAddress)
        #expect(system.text == "No address returned · 21 ms" && system.detail == nil)
    }

    @Test("at most four addresses are shown, one that met the expectation first")
    func addresses() throws {
        let found = CheckObservation.addresses(try (1...5).map { try Self.address("192.0.2.\($0)") } + [try Self.address("198.51.100.7")])
        #expect(Self.result(try Self.ask("198.51.100.0/24"), found).text == "198.51.100.7, 192.0.2.1, 192.0.2.2, 192.0.2.3 and 2 more · 21 ms")
        #expect(Self.result(try Self.ask("203.0.113.0/24"), found).mark == .failed)
        #expect(Self.result(try Self.lookUp(), .addresses([try Self.address("192.0.2.1")])).text == "192.0.2.1 · 21 ms")
    }

    @Test("durations are whole milliseconds, then tenths of a second", arguments: [
        (Duration.microseconds(300), "under 1 ms"), (.milliseconds(1), "1 ms"), (.milliseconds(999), "999 ms"),
        (.milliseconds(1000), "1.0 s"), (.milliseconds(2380), "2.3 s"),
    ])
    func durations(elapsed: Duration, text: String) throws {
        #expect(Self.result(try Self.lookUp(), .noAddress, elapsed).text.hasSuffix(" · " + text))
    }

    @Test("a row says the verdict in words, and nothing of an old result while it runs")
    @MainActor
    func rows() throws {
        let check = try Self.connect("example.org")
        let ended = Date(timeIntervalSince1970: 1000)
        var result = CheckResult(id: check.id, revision: check.revision, observation: .notConnected, verdict: .failed, elapsed: .milliseconds(21))
        result.ended = ended
        let last = ChecksModel.LastRun(check: check, result: result)
        let row = CheckRowDisplay(check, last: last, isRunning: false, now: ended.addingTimeInterval(190))
        #expect(row.mark == .failed && row.result == "Failed: Could not connect · 21 ms" && row.detail != nil)
        #expect(row.timing == "Only when I ask · Last run 3 min ago")
        let running = CheckRowDisplay(check, last: last, isRunning: true, now: ended)
        #expect(running.mark == nil && running.result == "Running…" && running.detail == nil)
        #expect(CheckRowDisplay(check, last: nil, isRunning: false, now: ended).result == "Not run yet")
        #expect(CheckRowDisplay.age(-5) == "less than a minute ago" && CheckRowDisplay.age(7300) == "2 h ago")
    }

    @Test("the sidebar counts the last results and marks a failure or an unusable file")
    func sidebar() throws {
        let one = CheckStore.State.ready([try Self.connect("example.org")])
        func shown(_ state: CheckStore.State?, _ verdicts: [CheckVerdict] = []) -> String {
            let display = ChecksSidebarDisplay(state: state, verdicts: verdicts)
            return display.text + (display.showsMark ? " !" : "")
        }
        #expect(shown(nil) == "" && shown(.ready([])) == "None yet" && shown(one) == "1 saved")
        #expect(shown(one, [.pass]) == "1 passed" && shown(one, [.pass, .failed, .pass]) == "2 passed, 1 failed !")
        #expect(shown(.unreadable) == "Not available !")
    }
}
