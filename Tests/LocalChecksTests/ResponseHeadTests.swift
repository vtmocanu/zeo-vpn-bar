import Testing
@testable import LocalChecks

@Suite("The beginning of an HTTP answer")
struct ResponseHeadTests {
    static func read(_ text: String) -> ResponseHead.Progress {
        var head = ResponseHead()
        return head.read(text.utf8)
    }

    @Test("the status and the targets are read, whole or byte by byte", arguments: [
        ("HTTP/1.1 200 OK\r\n\r\n", 200, []), ("HTTP/1.0 404\r\n\r\n", 404, []), ("HTTP/1.1 200 \r\nA: b\r\n\r\nbody", 200, []), ("HTTP/1.1 200 OK\nA: b\n\n", 200, []),
        ("HTTP/1.1 302 Found\r\nLOCATION: \t /in \t\r\n\r\n", 302, ["/in"]), ("HTTP/1.1 302 Found\r\nLocation:\r\n\r\n", 302, [""]),
        ("HTTP/1.1 302 x\r\nLocation: /a\r\nX-Location: /b\r\nLocation: /c\r\n\r\n", 302, ["/a", "/c"]),
        ("HTTP/1.1 302 x\r\nLocation: /a\r\n /b\r\nB: c\r\n d\r\n\r\n", 302, ["/a", ""]),
        ("HTTP/1.1 100 Continue\r\nLocation: /no\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 503 Busy\r\n\r\n", 503, []),
    ] as [(String, Int, [String])])
    func answers(text: String, status: Int, locations: [String]) {
        #expect(Self.read(text) == .answer(status: status, locations: locations))
        var head = ResponseHead(), last = ResponseHead.Progress.incomplete
        for byte in text.utf8 where last == .incomplete { last = head.read([byte]) }
        #expect(last == .answer(status: status, locations: locations))
    }

    @Test("what is not an answer is said at once", arguments: [
        "\r\n", "SSH-2.0-x\r\n", "HTTP/2 200\r\n", "HTTP/1.1  200 OK\r\n", "HTTP/1.1 20\r\n", "HTTP/1.1 2000\r\n", "HTTP/1.1 099 x\r\n", "HTTP/1.1 600 x\r\n", "http/1.1 200 OK\r\n",
        "HTTP/1.1 101 Switching\r\n", "HTTP/1.1 200 OK\r\nno colon\r\n", "HTTP/1.1 200 OK\r\n: x\r\n", "HTTP/1.1 200 OK\r\nA : b\r\n", "HTTP/1.1 200 OK\r\nA(b): c\r\n", "HTTP/1.1 200 OK\r\n a: b\r\n",
        "HTTP/1.1 100 x\r\nA: b\r\n\r\nHTTP/1.1 200 OK\r\n a: b\r\n", "HTTP/1.1 200 O\rK\r\n", "HTTP/1.1 200 OK\r\nA: \0\r\n",
    ])
    func invalid(text: String) { #expect(Self.read(text) == .invalid) }

    @Test("an unfinished header is not an answer")
    func incomplete() {
        var head = ResponseHead()
        #expect(!head.hasBegun)
        #expect(head.read("HTTP/1.1 200 OK\r\nA: b\r\n".utf8) == .incomplete && head.hasBegun)
    }

    @Test("sixteen KiB and four interim answers are the limit")
    func limits() {
        let start = "HTTP/1.1 200 OK\r\nA: ", end = "\r\n\r\n"
        let room = ResponseHead.maximumBytes - start.utf8.count - end.utf8.count
        #expect(Self.read(start + String(repeating: "a", count: room) + end) == .answer(status: 200, locations: []))
        #expect(Self.read(start + String(repeating: "a", count: room + 1) + end) == .invalid)
        // No end of line in sight.
        #expect(Self.read(String(repeating: "a", count: ResponseHead.maximumBytes + 1)) == .invalid)
        let interim = "HTTP/1.1 100 Continue\r\n\r\n", final = "HTTP/1.1 200 OK\r\n\r\n"
        #expect(Self.read(String(repeating: interim, count: 4) + final) == .answer(status: 200, locations: []))
        #expect(Self.read(String(repeating: interim, count: 5) + final) == .invalid)
    }
}
