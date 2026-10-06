#if DEBUG
import Darwin
import Foundation
import VPNCore

enum LiveConfigurationFailure: String, Error { case file, location, schema }
struct LiveConfiguration: Decodable, Sendable {
    struct Endpoint: Decodable, Sendable { let host: String; let port: Int }
    struct Profile: Decodable, Sendable {
        let slot: String
        let endpoints: [Endpoint]
        let pins: [String]
        let username: String
        let certificateFile: String?
    }
    struct PublicTrustControl: Decodable, Sendable { let enabled: Bool; let host: String; let port: Int }
    let profiles: [Profile]
    let publicTrustControl: PublicTrustControl?

    static func requireOutsideRepository(_ path: String) throws {
        guard path.hasPrefix("/"), !path.contains("\0"), let resolved = realpath(path, nil) else { throw LiveConfigurationFailure.location }
        let canonical = String(cString: resolved); free(resolved)
        guard canonical == path else { throw LiveConfigurationFailure.location }
        try requireNonRepositoryAncestors(URL(fileURLWithPath: path).deletingLastPathComponent())
    }
    private static func requireNonRepositoryAncestors(_ parent: URL) throws {
        var cursor = parent
        for _ in 0..<64 {
            var info = stat()
            if lstat(cursor.appendingPathComponent(".git").path, &info) == 0 { throw LiveConfigurationFailure.location }
            guard errno == ENOENT else { throw LiveConfigurationFailure.location }
            if cursor.path == "/" { return }
            cursor.deleteLastPathComponent()
        }
        throw LiveConfigurationFailure.location
    }
    static func writeTemplate(_ path: String) throws {
        guard getuid() != 0, geteuid() != 0, path.hasPrefix("/"), !path.contains("\0") else { throw LiveConfigurationFailure.location }
        let url = URL(fileURLWithPath: path)
        let parent = url.deletingLastPathComponent()
        guard let resolved = realpath(parent.path, nil) else { throw LiveConfigurationFailure.location }
        let canonical = String(cString: resolved); free(resolved)
        guard canonical == parent.path else { throw LiveConfigurationFailure.location }
        try requireNonRepositoryAncestors(parent)
        let fd = Darwin.open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW_ANY | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw LiveConfigurationFailure.file }
        defer { Darwin.close(fd) }
        guard fchmod(fd, 0o600) == 0, writeLaneReport(template + Data([10]), to: fd) == .written,
              fsync(fd) == 0 else { throw LiveConfigurationFailure.file }
    }
    static func load(_ path: String) throws -> Self {
        guard getuid() != 0, geteuid() != 0 else { throw GuardFailure.desktopRequired }
        try requireOutsideRepository(path)
        let fd = Darwin.open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard fd >= 0 else { throw LiveConfigurationFailure.file }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid(),
              info.st_mode & 0o7777 == 0o600, info.st_nlink == 1,
              (1...32_768).contains(info.st_size) else { throw LiveConfigurationFailure.file }
        var data = Data(); var bytes = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = Darwin.read(fd, &bytes, bytes.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw LiveConfigurationFailure.file }
            if count == 0 { break }
            guard data.count + count <= 32_768 else { throw LiveConfigurationFailure.file }
            data.append(contentsOf: bytes.prefix(count))
        }
        return try decode(data)
    }
    static func decode(_ data: Data) throws -> Self {
        func keys(_ value: Any, _ allowed: Set<String>) throws -> [String: Any] {
            guard let object = value as? [String: Any], Set(object.keys).isSubset(of: allowed) else { throw LiveConfigurationFailure.schema }
            return object
        }
        let object = try keys(JSONSerialization.jsonObject(with: data), ["profiles", "publicTrustControl"])
        guard let profiles = object["profiles"] as? [Any], (1...2).contains(profiles.count) else { throw LiveConfigurationFailure.schema }
        for raw in profiles {
            let profile = try keys(raw, ["slot", "endpoints", "pins", "username", "certificateFile"])
            guard let endpoints = profile["endpoints"] as? [Any] else { throw LiveConfigurationFailure.schema }
            for endpoint in endpoints { _ = try keys(endpoint, ["host", "port"]) }
        }
        if let control = object["publicTrustControl"] { _ = try keys(control, ["enabled", "host", "port"]) }
        let config = try JSONDecoder().decode(Self.self, from: data)
        let slots = config.profiles.map(\.slot)
        guard Set(slots).count == slots.count, Set(slots).isSubset(of: ["A", "B"]) else { throw LiveConfigurationFailure.schema }
        for profile in config.profiles {
            guard (1...4).contains(profile.endpoints.count), (1...4).contains(profile.pins.count),
                  VPNUsername(rawValue: profile.username) != nil,
                  profile.pins.allSatisfy({ ServerPin(rawValue: $0) != nil }),
                  Set(profile.pins).count == profile.pins.count,
                  profile.slot == "A" ? profile.certificateFile == nil : profile.certificateFile != nil else { throw LiveConfigurationFailure.schema }
            for endpoint in profile.endpoints { _ = try VPNEndpoint(host: endpoint.host, port: endpoint.port) }
            if let path = profile.certificateFile { guard path.hasPrefix("/"), !path.contains("\0") else { throw LiveConfigurationFailure.schema } }
        }
        if let control = config.publicTrustControl { _ = try VPNEndpoint(host: control.host, port: control.port) }
        return config
    }
    static var template: Data {
        Data("""
        {
          "profiles": [
            {"slot":"A","endpoints":[{"host":"vpn.example.com","port":443}],"pins":["pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],"username":"replace-locally"},
            {"slot":"B","endpoints":[{"host":"vpn.example.com","port":443}],"pins":["pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],"username":"replace-locally","certificateFile":"/replace/outside-repository/client.p12"}
          ],
          "publicTrustControl":{"enabled":false,"host":"www.example.com","port":443}
        }
        """.utf8)
    }
    static func selfTest() throws {
        _ = try decode(template)
        guard LiveSlots.parse("A") == ["A"], LiveSlots.parse("B") == ["B"], LiveSlots.parse("AB") == ["A", "B"],
              LiveSlots.parse("BA") == nil, LiveSlots.parse("") == nil, LiveSlots.parse("C") == nil else { throw LiveConfigurationFailure.schema }
        for keep in [0, 1] {
            var single = try JSONSerialization.jsonObject(with: template) as! [String: Any]
            single["profiles"] = [(single["profiles"] as! [[String: Any]])[keep]]
            guard try decode(JSONSerialization.data(withJSONObject: single)).profiles.map(\.slot) == [keep == 0 ? "A" : "B"] else {
                throw LiveConfigurationFailure.schema
            }
        }
        var duplicate = try JSONSerialization.jsonObject(with: template) as! [String: Any]
        let first = (duplicate["profiles"] as! [[String: Any]])[0]
        duplicate["profiles"] = [first, first]
        do { _ = try decode(JSONSerialization.data(withJSONObject: duplicate)); throw LiveConfigurationFailure.file }
        catch LiveConfigurationFailure.schema {}
        var fields = try JSONSerialization.jsonObject(with: template) as! [String: Any]
        fields["password"] = "forbidden-config-field"
        do { _ = try decode(JSONSerialization.data(withJSONObject: fields)); throw LiveConfigurationFailure.file }
        catch LiveConfigurationFailure.schema {}
        var profiles = try JSONSerialization.jsonObject(with: template) as! [String: Any]
        var rows = profiles["profiles"] as! [[String: Any]]
        rows[0]["slot"] = "B"; profiles["profiles"] = rows
        do { _ = try decode(JSONSerialization.data(withJSONObject: profiles)); throw LiveConfigurationFailure.file }
        catch LiveConfigurationFailure.schema {}
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-live-config-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("config.json")
        try template.write(to: file); guard chmod(file.path, 0o600) == 0 else { throw LiveConfigurationFailure.file }
        guard let resolved = realpath(file.path, nil) else { throw LiveConfigurationFailure.file }
        let path = String(cString: resolved); free(resolved)
        _ = try load(path)
        guard chmod(path, 0o644) == 0 else { throw LiveConfigurationFailure.file }
        do { _ = try load(path); throw LiveConfigurationFailure.schema }
        catch LiveConfigurationFailure.file {}
        guard chmod(path, 0o600) == 0 else { throw LiveConfigurationFailure.file }
        let linkPath = directory.appendingPathComponent("linked.json").path
        guard link(path, linkPath) == 0 else { throw LiveConfigurationFailure.file }
        do { _ = try load(path); throw LiveConfigurationFailure.schema } catch LiveConfigurationFailure.file {}
        guard unlink(linkPath) == 0 else { throw LiveConfigurationFailure.file }
        let symlinkPath = directory.appendingPathComponent("symlink.json").path
        guard symlink(path, symlinkPath) == 0 else { throw LiveConfigurationFailure.file }
        do { _ = try load(symlinkPath); throw LiveConfigurationFailure.schema } catch LiveConfigurationFailure.location {}
        let marker = directory.appendingPathComponent(".git")
        try Data().write(to: marker)
        do { _ = try load(path); throw LiveConfigurationFailure.schema } catch LiveConfigurationFailure.location {}
        try FileManager.default.removeItem(at: marker)
        try Data(repeating: 32, count: 32_769).write(to: file)
        do { _ = try load(path); throw LiveConfigurationFailure.schema } catch LiveConfigurationFailure.file {}
    }
}
/// The live slots one invocation runs: A (GlobalProtect), B (AnyConnect with
/// a client certificate) or both concurrently. Root takes it from its own
/// argument, never from the private config.
enum LiveSlots {
    static func parse(_ text: String) -> [String]? {
        switch text {
        case "A": ["A"]
        case "B": ["B"]
        case "AB": ["A", "B"]
        default: nil
        }
    }
}
#endif
