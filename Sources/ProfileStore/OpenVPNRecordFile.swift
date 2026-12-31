import Foundation
import StrictJSON
import VPNCore

/// The file form of an ``OpenVPNRecord``. What is read from it goes through the
/// checks of its type again, because another program can change the file. Not
/// checked here: the times, how wide a route is, the number of authorities, and
/// control characters in the question. Whoever uses those checks them.
enum OpenVPNRecordFile {
    static let version = 1
    /// The certificates are at most 32 KiB; everything else is small.
    static let maximumBytes = 128 * 1_024

    private struct Server: Codable { var host: String, port: Int, transport: String }
    private struct Trust: Codable {
        var authority: String?, mark: String?, name: String?, nameCheck: String?, fingerprints: [String]?
    }
    private struct Challenge: Codable { var question: String, showsAnswer: Bool }

    private struct Root: Codable {
        var schemaVersion: Int
        var importID: String
        var servers: [Server]
        var shufflesServers: Bool
        var trust: Trust
        var clientCertificate: String?
        var clientKeyNeedsPassphrase: Bool
        var controlKey: String?
        var controlKeyDirection: UInt8?
        var asksForPassword: Bool
        var forgetsPassword: Bool
        var challenge: Challenge?
        var cipher: String
        var cbc: String
        var digest: String
        var requiresTLS13: Bool
        var compression: String?
        var ping: UInt32?
        var pingRestart: UInt32?
        var renegotiate: UInt32?
        var tunnelMTU: UInt16?
        var mssfix: UInt16?
        var mssfixMeasure: String?
        var routes: [String]
        var excludedRoutes: [String]
        var dnsServers: [String]
        var dnsDomains: [String]
    }

    static func encode(_ record: OpenVPNRecord) throws -> Data {
        let settings = record.settings
        var trust = Trust()
        switch settings.trust {
        case .authority(let text, let mark, let name):
            (trust.authority, trust.mark) = (text, mark.rawValue)
            switch name {
            case .subject(let text)?: (trust.name, trust.nameCheck) = (text, "subject")
            case .name(let text)?: (trust.name, trust.nameCheck) = (text, "name")
            case .namePrefix(let text)?: (trust.name, trust.nameCheck) = (text, "name-prefix")
            case nil: break
            }
        case .fingerprints(let values, let mark): (trust.fingerprints, trust.mark) = (values, mark?.rawValue)
        }
        var direction: UInt8?
        let controlKey: String? = switch settings.controlKeyKind {
        case .tlsAuth(let value)?: { direction = value; return "tls-auth" }()
        case .tlsCrypt?: "tls-crypt"
        case .tlsCryptV2?: "tls-crypt-v2"
        case nil: nil
        }
        return try JSONEncoder.canonical.encode(Root(
            schemaVersion: version, importID: record.importID.rawValue,
            servers: settings.servers.map { Server(host: $0.endpoint.host, port: Int($0.endpoint.port), transport: $0.transport.rawValue) },
            shufflesServers: settings.shufflesServers, trust: trust, clientCertificate: settings.clientCertificate,
            clientKeyNeedsPassphrase: record.clientKeyNeedsPassphrase, controlKey: controlKey, controlKeyDirection: direction,
            asksForPassword: settings.asksForPassword, forgetsPassword: settings.forgetsPassword,
            challenge: settings.challenge.map { Challenge(question: $0.question, showsAnswer: $0.showsAnswer) },
            cipher: settings.cipher.rawValue, cbc: settings.cbc.rawValue, digest: settings.digest.rawValue,
            requiresTLS13: settings.requiresTLS13, compression: settings.compression?.rawValue,
            ping: settings.timing.ping, pingRestart: settings.timing.pingRestart, renegotiate: settings.timing.renegotiate,
            tunnelMTU: settings.tunnelMTU, mssfix: settings.mssfix?.size, mssfixMeasure: settings.mssfix?.measure.rawValue, routes: settings.routes.map(\.rawValue),
            excludedRoutes: settings.excludedRoutes.map(\.rawValue), dnsServers: settings.dnsServers.map(\.rawValue),
            dnsDomains: settings.dnsDomains.map(\.rawValue)
        ))
    }

    static func decode(_ data: Data) -> ProfileStore.OpenVPNRecordState {
        guard let value = try? JSONScanner.parse(data, maxDepth: 5), case .object(let fields) = value,
              case .number(let found)? = fields["schemaVersion"], let found = Int(found), found >= 1
        else { return .unreadable }
        guard found == version else { return .newerVersion }
        // Reading, writing and comparing refuses every key that is not known.
        guard let root = try? JSONDecoder().decode(Root.self, from: data),
              let again = try? JSONEncoder.canonical.encode(root), (try? JSONScanner.parse(again, maxDepth: 5)) == value,
              let record = record(root)
        else { return .unreadable }
        return .ready(record)
    }

    private static func record(_ root: Root) -> OpenVPNRecord? {
        func all<Value>(_ texts: [String], _ make: (String) -> Value?) -> [Value]? {
            let values = texts.compactMap(make)
            return values.count == texts.count ? values : nil
        }
        /// Nil when the text is there and has no meaning.
        func optional<Value>(_ text: String?, _ make: (String) -> Value?) -> Value?? {
            guard let text else { return .some(nil) }
            return make(text).map { .some($0) }
        }
        func isWhole(_ text: String, _ labels: [String]) -> Bool {
            Array(text.utf8).withUnsafeBytes { PEMText.isWhole($0, labels: labels) }
        }
        let servers = root.servers.compactMap { server -> OpenVPNSettings.Server? in
            guard let endpoint = try? VPNEndpoint(host: server.host, port: server.port),
                  let transport = OpenVPN.Transport(rawValue: server.transport) else { return nil }
            return .init(endpoint: endpoint, transport: transport)
        }
        guard let importID = OpenVPNImportID(rawValue: root.importID),
              servers.count == root.servers.count, (1...OpenVPNSettings.maximumServers).contains(servers.count),
              let trust = trust(root.trust, isWhole),
              root.clientCertificate.map({ isWhole($0, PEMText.certificateLabels) }) ?? true,
              root.clientCertificate != nil || root.asksForPassword,
              root.controlKeyDirection.map({ $0 <= 1 && root.controlKey == "tls-auth" }) ?? true,
              root.challenge.map({ (1...OpenVPNSettings.Challenge.maximumBytes).contains($0.question.utf8.count) }) ?? true,
              let cipher = OpenVPN.Cipher(rawValue: root.cipher), let cbc = OpenVPNSettings.CBCUse(rawValue: root.cbc),
              cipher.isCBC == (cbc != .never), let digest = OpenVPN.Digest(rawValue: root.digest),
              let compression = optional(root.compression, OpenVPN.Compression.init),
              root.tunnelMTU.map(EngineNetworkMetadata.mtuRange.contains) ?? true,
              let mssfix = segmentLimit(root),
              root.routes.count + root.excludedRoutes.count <= OpenVPNSettings.maximumRoutes,
              root.dnsServers.count <= EngineNetworkMetadata.maximumDNSServers,
              root.dnsDomains.count <= EngineNetworkMetadata.maximumSplitDNSDomains,
              let routes = all(root.routes, IPPrefix.init), let excluded = all(root.excludedRoutes, IPPrefix.init),
              let dnsServers = all(root.dnsServers, IPAddressLiteral.init), let dnsDomains = all(root.dnsDomains, DNSDomain.init)
        else { return nil }

        var settings = OpenVPNSettings(servers: servers, trust: trust)
        switch root.controlKey {
        case nil: break
        case "tls-auth"?: settings.controlKeyKind = .tlsAuth(direction: root.controlKeyDirection)
        case "tls-crypt"?: settings.controlKeyKind = .tlsCrypt
        case "tls-crypt-v2"?: settings.controlKeyKind = .tlsCryptV2
        default: return nil
        }
        settings.shufflesServers = root.shufflesServers
        settings.clientCertificate = root.clientCertificate
        settings.asksForPassword = root.asksForPassword
        settings.forgetsPassword = root.forgetsPassword
        settings.challenge = root.challenge.map { .init(question: $0.question, showsAnswer: $0.showsAnswer) }
        (settings.cipher, settings.cbc, settings.digest) = (cipher, cbc, digest)
        settings.requiresTLS13 = root.requiresTLS13
        settings.compression = compression
        settings.timing = .init(ping: root.ping, pingRestart: root.pingRestart, renegotiate: root.renegotiate)
        (settings.tunnelMTU, settings.mssfix) = (root.tunnelMTU, mssfix)
        (settings.routes, settings.excludedRoutes) = (routes, excluded)
        (settings.dnsServers, settings.dnsDomains) = (dnsServers, dnsDomains)
        return OpenVPNRecord(importID: importID, settings: settings, clientKeyNeedsPassphrase: root.clientKeyNeedsPassphrase)
    }

    /// The inner nil is a record without a limit, the outer one a bad value.
    private static func segmentLimit(_ root: Root) -> OpenVPN.SegmentLimit?? {
        switch (root.mssfix, root.mssfixMeasure) {
        case (nil, nil): return .some(nil)
        case (let size?, let measure?):
            return OpenVPN.SegmentLimit.Measure(rawValue: measure).flatMap { OpenVPN.SegmentLimit(size: size, measure: $0) }.map { .some($0) }
        default: return nil
        }
    }

    private static func trust(_ trust: Trust, _ isWhole: (String, [String]) -> Bool) -> OpenVPN.ServerTrust? {
        if let values = trust.fingerprints {
            guard trust.authority == nil, trust.name == nil, trust.nameCheck == nil,
                  (1...8).contains(values.count),
                  values.allSatisfy({ value in
                      let pairs = value.split(separator: ":", omittingEmptySubsequences: false)
                      return pairs.count == 32 && pairs.allSatisfy { $0.utf8.count == 2 && $0.utf8.allSatisfy(PEMText.isHexDigit) }
                  }) else { return nil }
            guard let text = trust.mark else { return .fingerprints(values, mark: nil) }
            return OpenVPN.ServerMark(rawValue: text).map { .fingerprints(values, mark: $0) }
        }
        guard let authority = trust.authority, isWhole(authority, PEMText.certificateLabels),
              let mark = trust.mark.flatMap(OpenVPN.ServerMark.init) else { return nil }
        guard let name = trust.name else { return trust.nameCheck == nil ? .authority(authority, mark: mark, name: nil) : nil }
        guard OpenVPN.NameCheck.isAllowed(name) else { return nil }
        switch trust.nameCheck {
        case "subject"?: return .authority(authority, mark: mark, name: .subject(name))
        case "name"?: return .authority(authority, mark: mark, name: .name(name))
        case "name-prefix"?: return .authority(authority, mark: mark, name: .namePrefix(name))
        default: return nil
        }
    }
}

/// The settings of imported OpenVPN profiles. They are not in the shared
/// profile file, because an older Zeo could then not read any profile.
extension ProfileStore {
    public enum OpenVPNRecordState: Equatable, Sendable {
        case missing
        case ready(OpenVPNRecord)
        /// Damaged, or changed by another program.
        case unreadable
        case newerVersion
    }

    public func openVPNRecord(for profile: ProfileID) throws -> OpenVPNRecordState {
        try requireLoaded()
        return try readOpenVPNRecord(profile)
    }

    private func readOpenVPNRecord(_ profile: ProfileID) throws -> OpenVPNRecordState {
        switch try POSIXFile.read(at: paths.openVPNFile(profile), cap: OpenVPNRecordFile.maximumBytes) {
        case .missing: .missing
        case .data(let data): OpenVPNRecordFile.decode(data)
        case .oversize, .notRegularFile: .unreadable
        }
    }

    /// Writes the settings of a profile in one step and reads them back. After
    /// an error, ``openVPNRecord(for:)`` tells which ones are in the file.
    /// Those of a stored profile are replaced only while the profile file is the
    /// one in memory: another copy may have saved the profile in a newer form.
    public func saveOpenVPNRecord(_ record: OpenVPNRecord, for profile: ProfileID) throws {
        try requireLoaded()
        try requireReady()
        try requireManifestReady()
        try requireWritable()
        guard !manifest.isTombstoned(profile) else { throw ProfileStoreError.profileDeletionPending }
        guard !catalog.contains(profile) || isProfilesFileCurrent() else { throw ProfileStoreError.profilesFileChanged }
        let data = try OpenVPNRecordFile.encode(record)
        // Before anything reaches the disk: a text in the wrong place could be
        // a key, and a file that stays behind would hold it.
        guard data.count <= OpenVPNRecordFile.maximumBytes, OpenVPNRecordFile.decode(data) == .ready(record) else {
            throw ProfileStoreError.writeVerificationFailed
        }
        try POSIXFile.ensureDirectory(paths.storeDirectory)
        try writer.writeAtomically(
            data, to: paths.openVPNFile(profile), backup: nil, directory: paths.openVPNDirectory,
            preserveExistingPrimaryAsBackup: false, readCap: OpenVPNRecordFile.maximumBytes,
            verify: { written in
                guard OpenVPNRecordFile.decode(written) == .ready(record) else { throw ProfileStoreError.writeVerificationFailed }
            })
        try POSIXFile.fsyncDirectory(paths.storeDirectory)
    }

    /// The settings now in the file, once it is certain that they stay there
    /// after a crash. Throws when that is not certain.
    public func durableOpenVPNRecord(for profile: ProfileID) throws -> OpenVPNRecordState {
        try requireLoaded()
        // Without the folder there are no settings, and only its absence has
        // to last.
        let hasFolder = try openVPNFileNames() != nil
        if hasFolder { try writer.syncDirectory(paths.openVPNDirectory) }
        try writer.syncDirectory(paths.storeDirectory)
        return hasFolder ? try readOpenVPNRecord(profile) : .missing
    }

    /// Makes an imported profile visible, or gives it the servers of its
    /// import. The name and the user's own routes of a stored one stay.
    /// After `savedNotSynced` it is in the file, after `writeOutcomeUnknown` it
    /// may be; after any other error it is not.
    @discardableResult
    public func publishOpenVPNProfile(_ id: ProfileID, newName: String?, endpoints: [VPNEndpoint]) throws -> VPNProfile {
        try requireLoaded()
        try requireReady()
        let stored = catalog.profiles.first { $0.id == id }
        guard (stored == nil) == (newName != nil), stored?.backend ?? .openVPN == .openVPN else {
            throw stored == nil ? ProfileStoreError.profileNotFound : .duplicateProfileID
        }
        let profile = try VPNProfile(
            id: id, displayName: stored?.displayName ?? newName ?? "", backend: .openVPN, endpoints: endpoints,
            networkPolicyExtension: stored?.networkPolicyExtension)
        try publish(profile)
        return profile
    }

    /// The profiles whose settings are left over: neither in the profile file
    /// nor in its backup, and with no clean-up open. Empty as long as one of
    /// the files cannot be read, when the profile file is not the one that was
    /// loaded or saved last, and when there is none at all: the right one
    /// may come back, and the keys would be gone. Throws while the last write of
    /// the profile file is not confirmed, for the same reason.
    public func leftoverOpenVPNProfiles() throws -> [ProfileID] {
        try requireLoaded()
        try requireReady()
        try requireManifestReady()
        try syncProfiles()
        guard isProfilesFileCurrent(), let backup = backupProfileIDs(), let names = try openVPNFileNames() else { return [] }
        // Every write here is one step of this actor, so none is under way.
        for name in names where name.hasPrefix(".tmp.") {
            POSIXFile.remove(paths.openVPNDirectory.appendingPathComponent(name, isDirectory: false))
        }
        return names.compactMap(ProfileID.init(rawValue:)).filter {
            !catalog.contains($0) && !backup.contains($0) && !manifest.isTombstoned($0)
        }
    }

    /// Nil when there is no folder yet.
    private func openVPNFileNames() throws -> [String]? {
        var status = stat()
        guard lstat(paths.openVPNDirectory.path, &status) == 0 else {
            if errno == ENOENT { return nil }
            throw ProfileStoreError.ioFailure(code: errno)
        }
        guard (status.st_mode & S_IFMT) == S_IFDIR else { throw ProfileStoreError.ioFailure(code: ENOTDIR) }
        return try FileManager.default.contentsOfDirectory(atPath: paths.openVPNDirectory.path)
    }

    /// Removes the settings of a profile that is not stored any more. They stay
    /// when the profile file or its backup, as they are now, name it or cannot
    /// be read: another copy may have put the profile back.
    public func removeOpenVPNRecord(for profile: ProfileID) throws {
        try requireLoaded()
        try requireReady()
        guard !catalog.contains(profile), profileIDs(in: paths.profilesFile)?.contains(profile) == false,
              backupProfileIDs()?.contains(profile) == false
        else { throw ProfileStoreError.duplicateProfileID }
        try POSIXFile.removeIfPresent(paths.openVPNFile(profile))
    }
}
