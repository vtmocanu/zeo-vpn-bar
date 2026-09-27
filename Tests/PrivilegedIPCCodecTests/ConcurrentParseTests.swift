import Foundation
import PrivilegedIPCCodec
import Testing

// Parsing from many threads at once: the in-place parser keeps no shared
// state, so concurrent parses must be independent. Under the thread
// sanitizer this also exercises the parser's inout sink on every thread
// (Phase 1 A23).

@Suite("Codec: concurrent parses")
struct ConcurrentParseTests {
    @Test
    func strictParsesRunConcurrently() throws {
        let data = Data(#"{"a":[1,2,{"b":"c"}],"d":null}"#.utf8)
        let expected = try StrictJSONParser.parse(data)
        let mismatches = Mismatches()
        DispatchQueue.concurrentPerform(iterations: 2_000) { _ in
            if (try? StrictJSONParser.parse(data)) != expected { mismatches.record() }
        }
        #expect(mismatches.count == 0)
    }

    @Test
    func requestDecodesRunConcurrently() {
        let frame = Data(#"{"operation":"health","payload":{},"protocolVersion":1,"requestID":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","wireEnvelopeVersion":1}"#.utf8)
        let mismatches = Mismatches()
        DispatchQueue.concurrentPerform(iterations: 2_000) { _ in
            let result = WireEnvelopeCodec.decodeRequest(frame)
            switch consume result {
            case .generic: break
            default: mismatches.record()
            }
        }
        #expect(mismatches.count == 0)
    }
}

private final class Mismatches: @unchecked Sendable {
    private let lock = NSLock()
    private var total = 0

    var count: Int { lock.withLock { total } }

    func record() { lock.withLock { total += 1 } }
}
