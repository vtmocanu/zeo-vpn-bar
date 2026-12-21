#if ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import Testing
@testable import ZeoVPNHelperCore
import FixtureDNSRecord
import FixtureRecordFileCases

// M3 D2c-1: reading the fixture DNS activation beside the lease journal,
// and the owner probe. Unprivileged: the sandbox store's owner is the test
// user. Synthetic documentation values only.

private let now: Int64 = 1_800_000_000

private struct StubProbe: FixtureOwnerProbe {
    let alive: Bool
    func isAlive(_ owner: FixtureDNSActivation.Owner) -> Bool { alive }
}

private func recordText(expiresAt: Int64 = now + 600) -> String {
    let entry = "{\"profileID\":\"6f9619ff-8b86-4011-b42d-00c04fc964ff\",\"endpoint\":{\"host\":\"gateway-a.test\",\"port\":8443},"
        + "\"serverPin\":\"pin-sha256:\(String(repeating: "A", count: 43))=\",\"servers\":[\"192.0.2.53\"],\"domains\":[\"corp.test\"],"
        + "\"unusedPartners\":[\"192.0.2.52\"]}"
    let owner = "{\"runID\":\"0000feed-0000-4000-8000-0000000000d2\",\"pid\":4242,\"startSeconds\":1700000000,\"startMicroseconds\":7}"
    return "{\"version\":2,\"expiresAt\":\(expiresAt),\"owner\":\(owner),\"entries\":[\(entry)]}"
}

/// A sandbox store, kept alive with its directory for every read.
private struct Opened {
    let sandbox: LeaseStoreSandbox
    let store: LeaseStore
    func readFixtureActivation() -> FixtureActivationFile { withExtendedLifetime(sandbox) { store.readFixtureActivation() } }
}

/// `layout` prepares `fixture-dns/` beneath the store's root.
private func store(_ layout: (String) throws -> Void = { _ in }) throws -> Opened {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try layout(sandbox.root + "/fixture-dns")
    return Opened(sandbox: sandbox, store: try LeaseStore.open(root: sandbox.root, expectedOwnerUID: getuid(), fileSystem: sandbox.fileSystem))
}

private func writeRecord(_ directory: String, text: String = recordText(), mode: mode_t = 0o600, directoryMode: mode_t = 0o700) throws {
    #expect(mkdir(directory, 0o700) == 0)
    let path = directory + "/activation.json"
    #expect(FileManager.default.createFile(atPath: path, contents: Data(text.utf8)))
    #expect(chmod(path, mode) == 0 && chmod(directory, directoryMode) == 0)
}

@Suite("Route slice: fixture DNS activation file")
struct FixtureActivationReadTests {
    @Test("a valid record of the store's owner reads as active only while its owner lives")
    func active() throws {
        let opened = try store { try writeRecord($0) }
        let file = opened.readFixtureActivation()
        guard case .bytes = file else { Issue.record("not read: \(file)"); return }
        guard case .active(let activation) = FixtureActivationRead.evaluate(file, now: now, probe: StubProbe(alive: true)) else {
            Issue.record("not active"); return
        }
        #expect(activation.owner.pid == 4242)
        #expect(FixtureActivationRead.evaluate(file, now: now, probe: StubProbe(alive: false)) == .ownerGone)
        // Parse refusals come before the probe.
        #expect(FixtureActivationRead.evaluate(file, now: now + 600, probe: StubProbe(alive: true)) == .refused(.parse(.expired)))
    }

    @Test("only a missing directory or file is absent")
    func absent() throws {
        let empty = try store()
        #expect(empty.readFixtureActivation() == .absent)
        let directoryOnly = try store { #expect(mkdir($0, 0o700) == 0) }
        #expect(directoryOnly.readFixtureActivation() == .absent)
    }

    /// The same table runs against the broker's reader (FixtureDNSStoreTests).
    @Test("the shared file layouts read as the broker's reader reads them", arguments: FixtureRecordFileCase.allCases)
    func sharedLayouts(_ layout: FixtureRecordFileCase) throws {
        let opened = try store { try layout.lay(at: $0) }
        let outcome: FixtureRecordFileCase.Outcome?
        switch opened.readFixtureActivation() {
        case .absent: outcome = .absent
        case .bytes: outcome = .bytes
        case .refused(.wrongType): outcome = .wrongType
        case .refused(.wrongMode): outcome = .wrongMode
        case .refused(.linked): outcome = .linked
        case .refused(.tooLarge): outcome = .tooLarge
        case .refused: outcome = nil
        }
        #expect(outcome == layout.expected)
    }

    @Test("a symlinked directory or file, or a non-directory, is the wrong type")
    func wrongType() throws {
        let linkedDirectory = try store { directory in
            let real = directory + "-real"
            try writeRecord(real)
            #expect(symlink(real, directory) == 0)
        }
        #expect(linkedDirectory.readFixtureActivation() == .refused(.wrongType))
        let linkedFile = try store { directory in
            #expect(mkdir(directory, 0o700) == 0)
            let real = directory + "/real.json"
            #expect(FileManager.default.createFile(atPath: real, contents: Data(recordText().utf8)) && chmod(real, 0o600) == 0)
            #expect(symlink(real, directory + "/activation.json") == 0)
        }
        #expect(linkedFile.readFixtureActivation() == .refused(.wrongType))
        let plainFile = try store { #expect(FileManager.default.createFile(atPath: $0, contents: Data())) }
        #expect(plainFile.readFixtureActivation() == .refused(.wrongType))
        let fifo = try store { directory in
            #expect(mkdir(directory, 0o700) == 0 && mkfifo(directory + "/activation.json", 0o600) == 0)
        }
        #expect(fifo.readFixtureActivation() == .refused(.wrongType))
    }

    @Test("a directory open to group or others, or a file not exactly 0600, is the wrong mode", arguments: [
        (mode_t(0o600), mode_t(0o750)), (0o600, 0o701), (0o640, 0o700), (0o400, 0o700), (0o604, 0o700), (0o700, 0o700),
    ])
    func wrongMode(file: mode_t, directory: mode_t) throws {
        let opened = try store { try writeRecord($0, mode: file, directoryMode: directory) }
        #expect(opened.readFixtureActivation() == .refused(.wrongMode))
    }

    @Test("a second hard link is refused")
    func linked() throws {
        let opened = try store { directory in
            try writeRecord(directory)
            #expect(link(directory + "/activation.json", directory + "/second.json") == 0)
        }
        #expect(opened.readFixtureActivation() == .refused(.linked))
    }

    @Test("more than the record bound is too large, without reading further")
    func tooLarge() throws {
        let padded = recordText() + String(repeating: " ", count: FixtureDNSActivation.maximumBytes)
        let opened = try store { try writeRecord($0, text: padded) }
        #expect(opened.readFixtureActivation() == .refused(.tooLarge))
    }

    @Test("a read failure is an I/O refusal, never absent")
    func ioFailure() throws {
        let opened = try store { try writeRecord($0) }
        opened.sandbox.fileSystem.inject(.read, code: EIO)
        #expect(opened.readFixtureActivation() == .refused(.io))
    }

    @Test("a degraded journal refuses even a valid activation; an operational store reads it")
    func degradedJournal() throws {
        for corrupt in [false, true] {
            let sandbox = try LeaseStoreSandbox()
            try sandbox.prepareRoot()
            if corrupt { try sandbox.writeJournal("{not json") }
            try writeRecord(sandbox.root + "/fixture-dns")
            let coordinator = sandbox.coordinator()
            let read = coordinator.fixtureActivation(now: now, probe: StubProbe(alive: true))
            if corrupt {
                #expect(read == .refused(.degraded))
            } else {
                guard case .active = read else { Issue.record("not active: \(read)"); return }
            }
        }
    }
}

@Suite("Route slice: fixture activation owner probe")
struct ProcessOwnerProbeTests {
    private func start(of pid: pid_t) throws -> (seconds: Int64, micros: Int32) {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        try #require(proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size)
        return (Int64(info.pbi_start_tvsec), Int32(info.pbi_start_tvusec))
    }

    private func owner(_ pid: pid_t, _ seconds: Int64, _ micros: Int32) -> FixtureDNSActivation.Owner {
        .init(runID: UUID(), pid: pid, startSeconds: seconds, startMicroseconds: micros)
    }

    @Test("this process, at its exact start and user, is alive; any other start or user is gone")
    func currentProcess() throws {
        let pid = getpid()
        let (seconds, micros) = try start(of: pid)
        let probe = ProcessOwnerProbe(expectedUID: getuid())
        #expect(probe.isAlive(owner(pid, seconds, micros)))
        #expect(!probe.isAlive(owner(pid, seconds, (micros + 1) % 1_000_000)))
        #expect(!probe.isAlive(owner(pid, seconds + 1, micros)))
        #expect(!ProcessOwnerProbe(expectedUID: getuid() &+ 1).isAlive(owner(pid, seconds, micros)))
        // The production probe requires root.
        #expect(ProcessOwnerProbe.production.expectedUID == 0)
        if getuid() != 0 { #expect(!ProcessOwnerProbe.production.isAlive(owner(pid, seconds, micros))) }
    }

    @Test("a zombie child, then the reaped child, is gone")
    func exitedChild() throws {
        var child: pid_t = 0
        let arguments = [strdup("sleep"), strdup("30"), nil]
        defer { arguments.forEach { free($0) } }
        let spawned = posix_spawn(&child, "/bin/sleep", nil, nil, arguments, nil)
        try #require(spawned == 0)
        let (seconds, micros) = try start(of: child)
        let probe = ProcessOwnerProbe(expectedUID: getuid())
        #expect(probe.isAlive(owner(child, seconds, micros)))
        #expect(kill(child, SIGKILL) == 0)
        // Wait for the exit without reaping: the child stays a zombie.
        var info = siginfo_t()
        try #require(waitid(P_PID, id_t(child), &info, WEXITED | WNOWAIT) == 0)
        #expect(!probe.isAlive(owner(child, seconds, micros)))
        var status: Int32 = 0
        try #require(waitpid(child, &status, 0) == child)
        #expect(!probe.isAlive(owner(child, seconds, micros)))
    }
}
#endif
