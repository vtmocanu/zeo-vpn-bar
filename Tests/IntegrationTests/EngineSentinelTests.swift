import Foundation
import Darwin
import PrivilegedIPCCodec
import Testing
@testable import ZeoVPNHelperCore

@Suite("Integration: OpenConnect sentinel instrument controls")
struct EngineSentinelTests {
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
        let capture = try await LaneConsoleCapture.begin()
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
