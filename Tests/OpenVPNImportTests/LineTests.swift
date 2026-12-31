import Testing
@testable import OpenVPNImport

@Suite struct LineTests {
    @Test(arguments: [
        ("remote a 1", ["remote", "a", "1"]), ("  a\t b  ", ["a", "b"]), ("# text", []), ("; text", []), ("a # b", ["a"]),
        ("a b#c", ["a", "b#c"]), (#"a "b c" d"#, ["a", "b c", "d"]), ("a 'b \\ c'", ["a", #"b \ c"#]),
        (#"a "b \" c""#, ["a", #"b " c"#]), (#"a b\ c"#, ["a", "b c"]), (#"a "" b"#, ["a", "", "b"]), ("", []),
    ] as [(String, [String])])
    func aLineIsSplit(line: String, words: [String]) { #expect(ConfigurationLines.words(line) == words) }

    @Test(arguments: [#"a "b"#, "a 'b", #"a b\"#, #"a b\n"#])
    func openQuotesAreRefused(line: String) { #expect(ConfigurationLines.words(line) == nil) }

    @Test func windowsLinesAndAByteOrderMarkAreRead() throws {
        let text = "\u{FEFF}" + (try file()).replacing("\n", with: "\r\n")
        #expect(refusals(text).isEmpty)
    }

    @Test func aFileAtTheLimitsIsReadAndOneOverIsNot() {
        func lines(_ bytes: [UInt8]) -> OpenVPNRefusal.Reason? {
            bytes.withUnsafeBytes { bytes in
                do throws(OpenVPNRefusal) {
                    _ = try ConfigurationLines(bytes)
                    return nil
                } catch { return error.reason }
            }
        }
        let newline = UInt8(ascii: "\n"), mark = UInt8(ascii: "#")
        #expect(lines(Array(repeating: newline, count: 2_000)) == nil)
        #expect(lines(Array(repeating: newline, count: 2_001)) == .tooManyLines)
        #expect(lines(Array(repeating: mark, count: 1_024)) == nil)
        #expect(lines(Array(repeating: mark, count: 1_025)) == .lineTooLong)
        #expect(lines(Array(repeating: newline, count: 64 * 1_024 + 1)) == .fileTooLarge)
    }

    @Test(arguments: [[0x00], [0x1B], [0xFF, 0xFE], [0xC2, 0x85], [0xE2, 0x80, 0xA8]] as [[UInt8]])
    func otherBytesAreNoText(bytes: [UInt8]) {
        #expect(refusals(Array("remote ".utf8) + bytes).map(\.reason) == [.notText])
    }

    /// Old files have comments in other encodings.
    @Test func aCommentMayHoldAnyBytes() throws {
        #expect(refusals([0x23, 0xFC, 0x0A] + Array(try file().utf8)).isEmpty)
    }

    // MARK: A wrong file

    @Test func aKeyFileGivesNothingAway() {
        #expect(refusals(ImportKeys.staticKey) == [OpenVPNRefusal(.keyOutsideBlock, line: 1)])
    }

    @Test func aKeyOrPasswordWithoutItsTagGivesNothingAway() throws {
        let digits = String(repeating: "0123456789abcdef", count: 2)
        for text in [digits, "example-name\nexample-password", "setenv opt example-password", "<example-password>\n</example-password>"] {
            let found = String(describing: refusals(try file(text)))
            #expect(!found.contains(digits) && !found.contains("example-"))
        }
        let notes = try settings(file("setenv opt example-password")).notes
        #expect(notes == [.unknownLeftOut(line: 5)])
    }

    @Test(arguments: ["<ca>\nabc", "<connection>\nremote a", "</ca>", "<connection>\n<connection>\n</connection>\n"])
    func blocksMustClose(text: String) { #expect(reasons(text).contains(.unclosedBlock)) }
}
