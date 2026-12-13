import SessionBrokerCore
import Testing

private func bytes(_ text: String) -> [UInt8] { Array(text.utf8) }

private func framed(_ body: String) -> [UInt8] { bytes("manifest \(body.utf8.count)\n") + bytes(body) }

@Suite struct FramingTests {
    @Test func manifestThenCommands() {
        var framer = BrokerInputFramer()
        let out = framer.feed(framed(#"{"a":1}"#) + bytes("next quiescence-root\nabort\n"))
        #expect(out == [
            .manifest(bytes(#"{"a":1}"#)),
            .command(.next("quiescence-root")),
            .command(.abort),
        ])
        #expect(framer.finish() == [.command(.endOfInput)])
    }

    @Test func manifestBodyMayContainNewlines() {
        var framer = BrokerInputFramer()
        #expect(framer.feed(framed("{\n}\n")) == [.manifest(bytes("{\n}\n"))])
    }

    @Test func byteAtATimeGivesTheSameResult() {
        let input = framed("xyz") + bytes("next a-1\n")
        var framer = BrokerInputFramer()
        var out: [BrokerInput] = []
        for byte in input { out += framer.feed([byte]) }
        #expect(out == [.manifest(bytes("xyz")), .command(.next("a-1"))])
    }

    @Test func badHeadersEndTheStream() {
        for header in ["manifest 0\n", "manifest 012\n", "manifest -1\n", "manifest 1x\n", "manifest\n",
                       "manifest  1\n", "Manifest 1\n", "manifest 65537\n", "next a\n"] {
            var framer = BrokerInputFramer()
            #expect(framer.feed(bytes(header) + bytes("xnext a\n")) == [.command(.invalid)], "\(header)")
            #expect(framer.finish() == [])
        }
        var framer = BrokerInputFramer()
        #expect(framer.feed(bytes("manifest 65536\n")) == [])
        var long = BrokerInputFramer()
        #expect(long.feed(bytes("manifest " + String(repeating: "1", count: 40))) == [.command(.oversize)])
    }

    @Test func abortKeepingEvidenceCarriesOneStrictCode() {
        var framer = BrokerInputFramer()
        _ = framer.feed(framed("{}"))
        #expect(framer.feed(bytes("abort keep-evidence helper-state-changed\n")) ==
                [.command(.abortKeepingEvidence("helper-state-changed"))])
        let longest = String(repeating: "a", count: BrokerInputFramer.maximumTokenBytes)
        var edge = BrokerInputFramer()
        _ = edge.feed(framed("{}"))
        #expect(edge.feed(bytes("abort keep-evidence \(longest)\n")) == [.command(.abortKeepingEvidence(longest))])
    }

    @Test func malformedAbortKeepingEvidenceIsInvalid() {
        for line in ["abort keep-evidence", "abort keep-evidence ", "abort keep-evidence A", "abort keep-evidence a b",
                     "abort keep-evidence a_b", "abort keep-evidence a\r", "abort  keep-evidence a", "abort keep-evidence\ta",
                     "abort keep a", "abort keep-evidence " + String(repeating: "a", count: BrokerInputFramer.maximumTokenBytes + 1)] {
            var framer = BrokerInputFramer()
            _ = framer.feed(framed("{}"))
            #expect(framer.feed(bytes(line + "\nabort\n")) == [.command(.invalid)], "\(line)")
            #expect(framer.finish() == [])
        }
    }

    @Test func invalidCommandsEndTheStream() {
        for line in ["next", "next ", "next A", "next a b", "next a\r", "abort ", " abort", "ABORT", "next a_b",
                     "next " + String(repeating: "a", count: BrokerInputFramer.maximumTokenBytes + 1), "", "run lane"] {
            var framer = BrokerInputFramer()
            _ = framer.feed(framed("{}"))
            #expect(framer.feed(bytes(line + "\nabort\n")) == [.command(.invalid)], "\(line)")
            #expect(framer.finish() == [])
        }
    }

    @Test func maximumTokenIsAccepted() {
        let token = String(repeating: "z", count: BrokerInputFramer.maximumTokenBytes)
        var framer = BrokerInputFramer()
        _ = framer.feed(framed("{}"))
        #expect(framer.feed(bytes("next \(token)\n")) == [.command(.next(token))])
    }

    @Test func oversizeLinesEndTheStream() {
        // 255 bytes plus the newline is the largest line; it is still parsed
        // (and here invalid, since the token is too long).
        var atCap = BrokerInputFramer()
        _ = atCap.feed(framed("{}"))
        #expect(atCap.feed(bytes(String(repeating: "x", count: 255) + "\n")) == [.command(.invalid)])

        var over = BrokerInputFramer()
        _ = over.feed(framed("{}"))
        #expect(over.feed(bytes(String(repeating: "x", count: 256))) == [.command(.oversize)])
        #expect(over.feed(bytes("\nabort\n")) == [])
        #expect(over.finish() == [])
    }

    @Test func endOfInputDropsAPartialLine() {
        var framer = BrokerInputFramer()
        _ = framer.feed(framed("{}") + bytes("next cle"))
        #expect(framer.finish() == [.command(.endOfInput)])
        #expect(framer.feed(bytes("anup\n")) == [])
    }

    @Test func endOfInputMidManifest() {
        var framer = BrokerInputFramer()
        #expect(framer.feed(bytes("manifest 10\n{}")) == [])
        #expect(framer.finish() == [.command(.endOfInput)])
    }
}
