import Foundation
import Darwin
import PrivilegedIPCCodec
import Testing
@testable import ZeoVPNHelperCore

@Suite("Integration: OpenConnect sentinel instrument controls")
struct EngineSentinelTests {
    @Test("real console finish with a planted forbidden marker writes only the withheld notice")
    func realFinishRefusalControl() async throws {
        var output: [Int32] = [-1, -1]
        guard pipe(&output) == 0 else { throw POSIXError(.EIO) }
        defer { output.forEach { if $0 >= 0 { Darwin.close($0) } } }
        let marker = Data("sentinel-real-finish-refusal".utf8)
        // begin holds the shared capture gate through descriptor restoration
        // in finish, serializing this planted marker with every capture user.
        // Other suites' console lines can interleave; unsafe captures withhold
        // those logs too. Assertions/results do not depend on console text.
        let capture = try await LaneConsoleCapture.begin(absent: [marker], name: .realFinishRefusal, replayDestination: output[1])
        let foreignLine = Data("unrelated-suite-console-line\n".utf8)
        foreignLine.withUnsafeBytes { #expect(Darwin.write(STDERR_FILENO, $0.baseAddress, $0.count) == $0.count) }
        marker.withUnsafeBytes { #expect(Darwin.write(STDOUT_FILENO, $0.baseAddress, $0.count) == $0.count) }
        do { _ = try await capture.finish(); Issue.record("Forbidden capture was accepted") }
        catch let error as LaneConsoleCapture.CaptureFailure {
            #expect(error.description == "Secret in real finish refusal")
            #expect(!SentinelScanner.carries(Data(error.description.utf8), marker))
        }
        Darwin.close(output[1]); output[1] = -1
        var bytes = [UInt8](repeating: 0, count: 1024)
        let count = Darwin.read(output[0], &bytes, bytes.count)
        try #require(count > 0)
        let observed = Data(bytes.prefix(count))
        #expect(observed == Data("[lane console capture withheld: incomplete or unsafe]\n".utf8))
        #expect(!SentinelScanner.carries(observed, marker))
    }
    @Test("unsafe or incomplete console capture emits a fixed notice rather than raw bytes")
    func replayRefusalControls() {
        let marker = Data("sentinel-console-replay".utf8)
        let safe = Data("ordinary-framework-result\n".utf8)
        #expect(LaneConsoleCapture.replayPayload(safe, absent: [marker], complete: true) == safe)
        for bytes in [safe, safe + marker, safe + Data(marker.base64EncodedString().utf8)] {
            let withheld = LaneConsoleCapture.replayPayload(bytes, absent: [marker], complete: false)
            #expect(!SentinelScanner.carries(withheld, marker))
            #expect(withheld.range(of: safe) == nil)
        }
        for bytes in [safe + marker, safe + Data(marker.base64EncodedString().utf8)] {
            let withheld = LaneConsoleCapture.replayPayload(bytes, absent: [marker], complete: true)
            #expect(!SentinelScanner.carries(withheld, marker))
            #expect(withheld.range(of: safe) == nil)
        }
    }
    @Test("plain-text captures detect embedded base64 secrets at every byte alignment",
          arguments: [0, 1, 2])
    func embeddedBase64AlignmentControl(prefixBytes: Int) {
        for trailingBytes in 0...2 {
            let marker = Data([0xFF, 0xFB, 0xEF]) + Data("sentinel-embedded-base64".utf8)
                + Data(repeating: 0xD3, count: trailingBytes)
            let prefix = Data([0x37, 0x91].prefix(prefixBytes))
            let payload = prefix + marker + Data([0xD7, 0xA9])
            for encoded in [payload.base64EncodedString(), Base64URLCodec.encode(Array(payload))] {
                let channel = Data(("log encoded=" + encoded + " end").utf8)
                #expect(channel.range(of: marker) == nil)
                if prefixBytes != 0 {
                    #expect(channel.range(of: Data(marker.base64EncodedString().utf8)) == nil)
                    #expect(channel.range(of: Data(Base64URLCodec.encode(Array(marker)).utf8)) == nil)
                }
                #expect(SentinelScanner.carries(channel, marker))
                #expect(!SentinelScanner.carries(channel, Data("unrelated-private-marker".utf8)))
            }
        }
    }
    @Test("invalid reserved-owner requests fail before an ownership syscall",
          arguments: [(UInt32(0), UInt32(0)), (34_000, 34_001), (34_000, 0), (34_128, 34_128), (33_999, 33_999)])
    func ownerRequestControls(pair: (UInt32, UInt32)) throws {
        let files = LaneIdentityFileSystem()
        do {
            try files.changeOwner(-1, uid: pair.0, gid: pair.1)
            Issue.record("An invalid owner request reached the mapping")
        } catch let error as LeaseFileSystemError {
            #expect(error.code == EINVAL)
        }
        #expect(files.ownerRequests == [.init(uid: pair.0, gid: pair.1, accepted: false)])
    }

    @Test("an unknown PID poll has no fabricated exit and is recorded")
    func unknownPIDPollControl() throws {
        let sandbox = try HelperSandbox()
        let fixture = try LaneRunnerFixture(directory: URL(fileURLWithPath: sandbox.base))
        let processes = LaneProcesses(verifier: fixture.verifier, arguments: ChildArgumentCapture())
        #expect(processes.pollExit(Int32.max) == nil)
        #expect(processes.unknownPIDPolls == [Int32.max])
    }
    @Test("the log instrument sees planted stdout and stderr bytes on their real descriptors")
    func logDescriptorControls() async throws {
        let capture = try await LaneConsoleCapture.begin(absent: [], name: .descriptorControls)
        let stdout = Data("sentinel-stdout-control".utf8)
        let stderr = Data("sentinel-stderr-control".utf8)
        stdout.withUnsafeBytes { #expect(Darwin.write(STDOUT_FILENO, $0.baseAddress, $0.count) == $0.count) }
        stderr.withUnsafeBytes { #expect(Darwin.write(STDERR_FILENO, $0.baseAddress, $0.count) == $0.count) }
        let bytes = try await capture.finish()
        #expect(SentinelScanner.carries(bytes, stdout))
        #expect(SentinelScanner.carries(bytes, stderr))
    }
    @Test("wire capture remains observable after a borrowed transport buffer is wiped")
    func borrowedFrameWipeControl() {
        let marker = Data("sentinel-borrowed-wire-buffer".utf8)
        var bytes = Array(marker)
        let wire = WireLog()
        bytes.withUnsafeMutableBytes { buffer in
            let borrowed = Data(bytesNoCopy: buffer.baseAddress!, count: buffer.count, deallocator: .none)
            wire.record(borrowed, nil)
            buffer.initializeMemory(as: UInt8.self, repeating: 0)
        }
        #expect(SentinelScanner.carries(wire.exchanges[0].request, marker))
        #expect(bytes.allSatisfy { $0 == 0 })
    }
    @Test("a sentinel across renamed-field chunk boundaries is detected without a plaintext copy")
    func chunkBoundaryControl() throws {
        let marker = Data((0..<4_001).map { UInt8(truncatingIfNeeded: $0 * 31 + 13) })
        let chunks = stride(from: 0, to: marker.count, by: 3_072).map { offset in
            Base64URLCodec.encode(Array(marker[offset..<min(marker.count, offset + 3_072)]))
        }
        let channel = try JSONSerialization.data(withJSONObject: ["renamed-field": chunks])
        #expect(channel.range(of: marker) == nil)
        #expect(channel.range(of: Data(Base64URLCodec.encode(Array(marker)).utf8)) == nil)
        #expect(SentinelScanner.carries(channel, marker))
        #expect(!SentinelScanner.carries(channel, Data("absent-fixture-marker".utf8)))
    }

    @Test("view-state descriptions and dumps retain observable byte-array controls")
    func byteArrayViewStateControl() {
        let marker = Data("sentinel-view-state-byte-copy".utf8)
        #expect(SentinelScanner.carries(SentinelScanner.text(Array(marker)), marker))
        #expect(!SentinelScanner.carries(SentinelScanner.text([UInt8](repeating: 0, count: 32)), marker))
    }
}
