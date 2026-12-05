import LiveFixtureGateway
import Testing

private let limits = LiveGatewayLimits.production

private func parse(_ text: String) -> LiveHTTPParseResult {
    LiveHTTPRequestParser.parse(Array(text.utf8), limits: limits)
}

/// A POST with no body whose filler header makes the request exactly `size` bytes.
private func request(ofSize size: Int) -> [UInt8] {
    let prefix = "POST / HTTP/1.1\r\nHost: localhost\r\nX-Fill: "
    let suffix = "\r\nContent-Length: 0\r\n\r\n"
    return Array((prefix + String(repeating: "a", count: size - prefix.utf8.count - suffix.utf8.count) + suffix).utf8)
}

@Suite("Live fixture: strict HTTP framing")
struct HTTPFramingTests {
    @Test func aWellFormedPostIsComplete() throws {
        guard case .complete(let request) = parse("POST / HTTP/1.1\r\nHost: localhost\r\nCookie: a=1; webvpnlogin=n\r\nContent-Length: 4\r\n\r\nbody")
        else { Issue.record("not complete"); return }
        #expect(request.method == .post)
        #expect(request.path == "/")
        #expect(request.body == Array("body".utf8))
        #expect(request.cookies["webvpnlogin"] == "n")
    }

    @Test func aPartialRequestIsIncomplete() {
        #expect(parse("POST / HTTP/1.1\r\nHost: local") == .incomplete)
        #expect(parse("POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nbo") == .incomplete)
        #expect(parse("POST / HTTP/1.1\r") == .incomplete)
    }

    @Test func theTunnelConnectIsTheOnlyConnect() {
        guard case .complete(let request) = parse("CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: localhost\r\n\r\n")
        else { Issue.record("tunnel connect refused"); return }
        #expect(request.method == .connect)
        #expect(parse("CONNECT /other HTTP/1.1\r\n\r\n") == .invalid)
        #expect(parse("CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nContent-Length: 1\r\n\r\nx") == .invalid)
    }

    @Test func theByteCapIsExact() {
        guard case .complete = LiveHTTPRequestParser.parse(request(ofSize: 32_768), limits: limits) else {
            Issue.record("a request of exactly 32 KiB was refused"); return
        }
        #expect(LiveHTTPRequestParser.parse(request(ofSize: 32_769), limits: limits) == .invalid)
        #expect(parse("POST / HTTP/1.1\r\nContent-Length: 32768\r\n\r\n") == .invalid)
    }

    @Test(arguments: [
        "POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.1\nHost: localhost\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: local\rhost\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\nx",
        "POST / HTTP/1.1\r\nContent-Length: 0x1\r\n\r\nx",
        "POST / HTTP/1.1\r\nContent-Length: 1 1\r\n\r\nx",
        "POST / HTTP/1.1\r\nHost: localhost\r\n folded\r\n\r\n",
        "POST / HTTP/1.1\r\nBad Name: x\r\n\r\n",
        "POST / HTTP/1.1\r\n: empty\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\u{0}b\r\n\r\n",
        "PUT / HTTP/1.1\r\n\r\n",
        "POST relative HTTP/1.1\r\n\r\n",
        "POST http://localhost/ HTTP/1.1\r\n\r\n",
        "POST  / HTTP/1.1\r\n\r\n",
        "POST / HTTP/2\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\nextra",
    ])
    func malformedFramingIsInvalid(_ text: String) {
        #expect(parse(text) == .invalid)
    }

    @Test func theHeaderCountIsBounded() {
        let headers = { (count: Int) in (0..<count).map { "X-\($0): v\r\n" }.joined() }
        guard case .complete = parse("GET / HTTP/1.1\r\n" + headers(64) + "\r\n") else {
            Issue.record("64 headers were refused"); return
        }
        #expect(parse("GET / HTTP/1.1\r\n" + headers(65) + "\r\n") == .invalid)
    }
}

@Suite("Live fixture: CSTP frame headers")
struct CSTPHeaderTests {
    @Test func validHeadersParse() {
        #expect(LiveCSTPHeader.parse(LiveCSTPHeader.encode(.dpdRequest), maximumLength: 1_024)
            == LiveCSTPHeader(kind: .dpdRequest, length: 0))
        #expect(LiveCSTPHeader.parse(LiveCSTPHeader.encode(.data, length: 1_024), maximumLength: 1_024)?.length == 1_024)
    }

    @Test func malformedOrOversizedHeadersAreRefused() {
        #expect(LiveCSTPHeader.parse(LiveCSTPHeader.encode(.data, length: 1_025), maximumLength: 1_024) == nil)
        var badMagic = LiveCSTPHeader.encode(.keepalive)
        badMagic[0] = UInt8(ascii: "X")
        #expect(LiveCSTPHeader.parse(badMagic, maximumLength: 1_024) == nil)
        var badVersion = LiveCSTPHeader.encode(.keepalive)
        badVersion[3] = 2
        #expect(LiveCSTPHeader.parse(badVersion, maximumLength: 1_024) == nil)
        var unknownType = LiveCSTPHeader.encode(.keepalive)
        unknownType[6] = 9
        #expect(LiveCSTPHeader.parse(unknownType, maximumLength: 1_024) == nil)
        var trailing = LiveCSTPHeader.encode(.keepalive)
        trailing[7] = 1
        #expect(LiveCSTPHeader.parse(trailing, maximumLength: 1_024) == nil)
        #expect(LiveCSTPHeader.parse(Array(LiveCSTPHeader.encode(.keepalive).prefix(7)), maximumLength: 1_024) == nil)
    }
}

/// Review round 1: the XML body is accepted only in the plain UTF-8 form.
@Suite struct XMLBodyTests {
    static let element = Array("<config-auth type=\"init\"/>".utf8)

    @Test(arguments: [
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth type=\"init\"/>",
        "<?xml version='1.0' encoding='utf-8' standalone='yes'?><config-auth type=\"init\"/>",
        "<?xml version=\"1.0\"?><config-auth type=\"init\"/>",
        "<config-auth type=\"init\"/>",
    ])
    func plainUTF8IsAccepted(_ text: String) {
        #expect(LiveXMLBody.utf8Document(Array(text.utf8)) == Array(text.utf8))
    }

    @Test func aUTF8ByteOrderMarkIsAcceptedAndRemoved() {
        #expect(LiveXMLBody.utf8Document([0xEF, 0xBB, 0xBF] + Self.element) == Self.element)
    }

    @Test(arguments: [
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><config-auth type=\"init\"/>",
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?><config-auth type=\"init\"/>",
        "<?xml version=\"1.0\" encoding=\"UTF-8 \"?><config-auth type=\"init\"/>",
        "<?xml version=\"1.1\"?><config-auth type=\"init\"/>",
        "<?xml version=\"1.0\" encoding=\"UTF-8\" encoding=\"UTF-8\"?><config-auth type=\"init\"/>",
        "<?xml version=\"1.0\"<config-auth type=\"init\"/>",
        " <?xml version=\"1.0\"?><config-auth type=\"init\"/>",
        "<config-auth type=\"init\"/><?xml version=\"1.0\"?>",
        "<?xml version=\"1.0\"?><?other x?><config-auth type=\"init\"/>",
        "<?xml version=\"1.0\"?><!DOCTYPE x><config-auth type=\"init\"/>",
        "<!ENTITY e \"v\"><config-auth type=\"init\"/>",
        "<config-auth type=\"init\"><!-- c --></config-auth>",
    ])
    func otherDeclarationsAreRefused(_ text: String) {
        #expect(LiveXMLBody.utf8Document(Array(text.utf8)) == nil)
    }

    @Test(arguments: [
        [0xFE, 0xFF] as [UInt8],             // UTF-16 BE mark
        [0xFF, 0xFE],                        // UTF-16 LE mark
        [0x00, 0x00, 0xFE, 0xFF],            // UTF-32 BE mark
        [0xFF, 0xFE, 0x00, 0x00],            // UTF-32 LE mark
        [0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF], // two UTF-8 marks
    ])
    func otherByteOrderMarksAreRefused(_ mark: [UInt8]) {
        #expect(LiveXMLBody.utf8Document(mark + Self.element) == nil)
    }

    @Test func utf16WithoutAMarkAndInvalidUTF8AreRefused() {
        let utf16 = Array("<?xml version=\"1.0\"?><config-auth type=\"init\"/>".utf16).flatMap { [UInt8($0 >> 8), UInt8($0 & 0xFF)] }
        #expect(LiveXMLBody.utf8Document(utf16) == nil)
        #expect(LiveXMLBody.utf8Document(Array("<config-auth type=\"".utf8) + [0xC3, 0x28] + Array("\"/>".utf8)) == nil)
        #expect(LiveXMLBody.utf8Document(Array("<config-auth type=\"init\"/>".utf8) + [0]) == nil)
    }
}
