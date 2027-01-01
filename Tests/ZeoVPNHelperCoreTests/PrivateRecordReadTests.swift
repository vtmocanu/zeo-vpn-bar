import Darwin
import Foundation
import Testing
import VPNCore
@testable import ZeoVPNHelperCore
import FixtureDNSRecord
import FixtureRecordFileCases

// PRD #4: how the helper reads the two records that can approve names, the
// user's approval and the administrator's grant, by the state of their folder
// and file alone. Unprivileged: the store's owner is the test user, so a wrong
// owner is out of reach here. What the bytes say is DNSApprovalTests' and
// DNSPilotGrantTests' matter.

private let user: UInt32 = 501
private let profile = ProfileID(rawValue: "6f9619ff-8b86-4011-b42d-00c04fc964ff")!

enum PrivateRecord: CaseIterable, Sendable {
    case approval, grant

    var folder: String { self == .approval ? "dns-approvals" : "dns-pilot" }
    var name: String { self == .approval ? DNSApproval.fileName(uid: user, profileID: profile) : "grant.json" }
    var limit: Int { self == .approval ? DNSApproval.maximumBytes : DNSPilotGrant.maximumBytes }

    func read(_ store: LeaseStore) -> FixtureActivationFile? {
        self == .approval ? store.readApproval(uid: user, profileID: profile) : store.readPilotGrant()
    }
}

@Suite("Route slice: reading the records that approve names")
struct PrivateRecordReadTests {
    /// What `record`'s reader says in a store that `layout` prepared.
    private func read(_ record: PrivateRecord, fault: Int32? = nil, _ layout: (_ folder: String) throws -> Void) throws -> FixtureActivationFile? {
        let sandbox = try LeaseStoreSandbox()
        try sandbox.prepareRoot()
        try layout(sandbox.root + "/" + record.folder)
        let store = try LeaseStore.open(root: sandbox.root, expectedOwnerUID: getuid(), fileSystem: sandbox.fileSystem)
        if let fault { sandbox.fileSystem.inject(.read, code: fault) }
        return withExtendedLifetime(sandbox) { record.read(store) }
    }

    @Test("every state of the folder and the file reads the same for both", arguments: PrivateRecord.allCases, FixtureRecordFileCase.allCases)
    func layouts(_ record: PrivateRecord, _ layout: FixtureRecordFileCase) throws {
        let file = try read(record) { try layout.lay(at: $0, name: record.name, oversize: record.limit + 1) }
        // Only a grant tells a folder that was never made from one without a file.
        if record == .grant, layout == .missingDirectory {
            #expect(file == nil)
            return
        }
        let expected: FixtureActivationFile = switch layout.expected {
        case .absent: .absent
        case .bytes: .bytes(Data(FixtureRecordFileCase.recordText.utf8))
        case .wrongType: .refused(.wrongType)
        case .wrongMode: .refused(.wrongMode)
        case .linked: .refused(.linked)
        case .tooLarge: .refused(.tooLarge)
        }
        #expect(file == expected)
    }

    @Test("a record of exactly the bound is read whole", arguments: PrivateRecord.allCases)
    func atTheBound(_ record: PrivateRecord) throws {
        let bytes = Data(repeating: UInt8(ascii: " "), count: record.limit)
        let file = try read(record) { folder in
            let path = folder + "/" + record.name
            #expect(mkdir(folder, 0o700) == 0 && FileManager.default.createFile(atPath: path, contents: bytes) && chmod(path, 0o600) == 0)
        }
        #expect(file == .bytes(bytes))
    }

    @Test("a read failure is an I/O refusal, never absent", arguments: PrivateRecord.allCases)
    func ioFailure(_ record: PrivateRecord) throws {
        let file = try read(record, fault: EIO) { try FixtureRecordFileCase.validRecord.lay(at: $0, name: record.name) }
        #expect(file == .refused(.io))
    }

    @Test("a degraded journal refuses both records, valid ones too; an operational store reads them")
    func degradedJournal() throws {
        let now: Int64 = 1_800_000_000
        let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 443)
        let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        let server = try #require(IPAddressLiteral(rawValue: "192.0.2.53")), domain = try #require(DNSDomain(rawValue: "corp.test"))
        let subject = try #require(DNSPilotSubject(profileID: profile, endpoint: endpoint, serverPin: pin, servers: [server], domains: [domain]))
        let gateways = try #require(ProfileGateways(endpoints: [endpoint], keys: [pin]))
        let yes = try #require(DNSApproval.Yes(subject, gateways: gateways, approvedAt: now))
        let approval = try #require(DNSApproval(uid: user, profileID: profile, decidedAt: now, decision: .approved([yes])))
        let grant = try #require(DNSPilotGrant(id: UUID(), uid: user, issuedAt: now, expiresAt: now + 600, entries: [subject]))
        for isCorrupt in [false, true] {
            let sandbox = try LeaseStoreSandbox()
            try sandbox.prepareRoot()
            if isCorrupt { try sandbox.writeJournal("{not json") }
            for (record, bytes) in [(PrivateRecord.approval, try approval.encoded()), (.grant, try grant.encoded())] {
                let folder = sandbox.root + "/" + record.folder, path = folder + "/" + record.name
                #expect(mkdir(folder, 0o700) == 0 && FileManager.default.createFile(atPath: path, contents: bytes) && chmod(path, 0o600) == 0)
            }
            let read = withExtendedLifetime(sandbox) { sandbox.coordinator().dnsApprovals(uid: user, profileID: profile, now: now) }
            if isCorrupt {
                #expect(read.user == .unreadable && read.grant == .refused(.degraded))
            } else {
                #expect(read.user == .decided(approval) && read.grant == .active(grant))
            }
        }
    }
}
