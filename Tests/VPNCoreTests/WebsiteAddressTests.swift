import Testing
import VPNCore

@Suite("A website's address")
struct WebsiteAddressTests {
    @Test("what is typed gets one form", arguments: [
        ("example.org", "https://example.org/"), ("EXAMPLE.org/Status", "https://example.org/Status"), ("example.org:443", "https://example.org/"),
        ("example.org:8443/a/b", "https://example.org:8443/a/b"), ("HTTP://example.org", "http://example.org/"), ("http://example.org:80/", "http://example.org/"),
        ("http://example.org:443/", "http://example.org:443/"), ("192.0.2.7/x", "https://192.0.2.7/x"), ("https://[2001:DB8::1]:8443", "https://[2001:db8::1]:8443/"),
        ("[2001:db8::1]", "https://[2001:db8::1]/"), ("example.org/%2Fa%20b;c=1,(2)", "https://example.org/%2Fa%20b;c=1,(2)"), ("example.org/a@b:c", "https://example.org/a@b:c"),
        ("example.org/to/http://example.com", "https://example.org/to/http://example.com"),
    ])
    func form(typed: String, text: String) throws {
        let site = try WebsiteAddress(typed)
        #expect(site.text == text)
        #expect(try WebsiteAddress(site.text) == site)
    }

    @Test("anything else is refused, with its reason", arguments: [
        ("", CheckValidationError.invalidWebsite), ("https://", .invalidWebsite), ("ftp://example.org", .invalidWebsite), ("file:///etc", .invalidWebsite),
        ("example.org/a b", .invalidWebsite), ("example.org/\r\nHost:x", .invalidWebsite), ("example.org/\u{E9}", .invalidWebsite), ("example.org/%2", .invalidWebsite),
        ("example.org/%zz", .invalidWebsite), ("example.org/\"", .invalidWebsite), ("example.org\\a", .invalidWebsite), ("example.org:0", .invalidWebsite),
        ("example.org:", .invalidWebsite), ("example.org:99999", .invalidWebsite), ("2001:db8::1", .invalidWebsite), ("[192.0.2.7]", .invalidWebsite),
        ("[2001:db8::1", .invalidWebsite), ("[2001:db8::1]x", .invalidWebsite), ("127.1", .invalidWebsite), ("me@example.org", .websiteHasSignIn),
        ("https://me:secret@example.org/", .websiteHasSignIn), ("example.org/?token=1", .websiteHasQuery), ("example.org?a", .websiteHasQuery), ("example.org/#a", .websiteHasQuery),
        ("example.org?to=http://example.com", .websiteHasQuery), ("//http://example.org", .invalidWebsite),
    ])
    func refused(typed: String, error: CheckValidationError) {
        #expect(throws: error) { try WebsiteAddress(typed) }
    }

    @Test("an address may be 1024 bytes long and no longer")
    func length() throws {
        let start = "https://example.org/"
        let longest = start + String(repeating: "a", count: WebsiteAddress.maximumBytes - start.utf8.count)
        #expect(try WebsiteAddress(longest).text == longest)
        #expect(throws: CheckValidationError.invalidWebsite) { try WebsiteAddress(longest + "a") }
        // The scheme that is added counts too.
        #expect(try WebsiteAddress(String(longest.dropFirst("https://".count))).text == longest)
        #expect(throws: CheckValidationError.invalidWebsite) { try WebsiteAddress(String(longest.dropFirst("https://".count)) + "a") }
    }

    @Test("a request names a port only if it is not the usual one")
    func authority() throws {
        #expect(try WebsiteAddress("example.org").authority == "example.org")
        #expect(try WebsiteAddress("http://example.org:443").authority == "example.org:443")
        #expect(try WebsiteAddress("[2001:db8::1]:8443").authority == "[2001:db8::1]:8443")
    }

    @Test("the host of a redirect is worked out, or not named", arguments: [
        ("https://login.example.com/in?next=1#a", "login.example.com"), ("HTTP://Login.Example.com:8080", "login.example.com"), ("//cdn.example.com/x", "cdn.example.com"),
        ("https://login.example.com:/", "login.example.com"), ("/in", "example.org"), ("in/here?x=//other.example.com", "example.org"), ("?a=b:c", "example.org"),
        ("", "example.org"), ("https://[2001:db8::1]/", "2001:db8::1"), ("https://192.0.2.7/", "192.0.2.7"),
        ("mailto:a@example.com", nil), ("javascript:alert(1)", nil), ("https:/in", nil), ("https:in", nil), ("https://me@login.example.com/", nil),
        ("https:///in", nil), ("https://log in.example.com/", nil), ("https://b\u{FC}cher.example/", nil), ("\\\\other.example.com", nil), ("https://127.1/", nil),
        ("https://login.example.com/%zz", nil), ("https://login.example.com/a?b=%2", nil), ("/in#a#b", nil), ("/a|b", nil), ("/in?a=/b?c&d=%20#e/f?g", "example.org"),
    ] as [(String, String?)])
    func redirect(location: String, host: String?) throws {
        #expect(try WebsiteAddress("https://example.org/a/b").redirectHost(location) == host)
    }

    @Test("a website is checked for this Mac only, and not at an address no check may be sent to")
    func definition() throws {
        let site = try WebsiteAddress("example.org")
        #expect(throws: CheckValidationError.notForScope) { try CheckDefinition(kind: .website(site, expect: .success), scope: .profile(ProfileID())) }
        #expect(throws: CheckValidationError.destinationNotAllowed) { try CheckDefinition(kind: .website(WebsiteAddress("224.0.0.1"), expect: nil)) }
        #expect(throws: CheckValidationError.cannotNotify) {
            try CheckDefinition(kind: .website(site, expect: nil), schedule: .one, notifiesWhenFailing: true)
        }
    }

    @Test("what counts as pass", arguments: [(200, true, true), (299, true, true), (300, true, false), (302, true, false), (399, true, false), (400, false, false), (503, false, false)])
    func verdict(status: Int, redirectPasses: Bool, successPasses: Bool) throws {
        let site = try WebsiteAddress("example.org"), seen = CheckObservation.answered(status: status, redirect: nil)
        #expect(try CheckDefinition(kind: .website(site, expect: .successOrRedirect)).verdict(for: seen) == (redirectPasses ? .pass : .failed))
        #expect(try CheckDefinition(kind: .website(site, expect: .success)).verdict(for: seen) == (successPasses ? .pass : .failed))
        #expect(try CheckDefinition(kind: .website(site, expect: nil)).verdict(for: seen) == nil)
        for other in [CheckObservation.certificateNotTrusted, .encryptionFailed, .noResponse, .invalidResponse, .timedOut, .refused(candidates: 1)] {
            #expect(try CheckDefinition(kind: .website(site, expect: .successOrRedirect)).verdict(for: other) == .failed)
        }
    }
}
