import CryptoKit
import Darwin
import Foundation
import Testing

/// Certificates and keys made for one test run by the Mac's own openssl.
struct TestKeys {
    enum Mark: String { case server, client, oldServer, none }

    let folder: URL

    init() throws {
        folder = FileManager.default.temporaryDirectory.appending(path: "zeo-openvpn-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try Data("""
        [server]
        keyUsage = digitalSignature, keyEncipherment
        extendedKeyUsage = serverAuth
        [client]
        keyUsage = digitalSignature, keyEncipherment
        extendedKeyUsage = clientAuth
        [oldServer]
        nsCertType = server
        [none]
        basicConstraints = CA:FALSE
        [req]
        distinguished_name = dn
        [dn]
        [authority]
        basicConstraints = critical, CA:TRUE
        """.utf8).write(to: folder.appending(path: "openssl.cnf"))
        for authority in ["ca", "other-ca"] {
            try openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2", "-subj", "/CN=\(authority)",
                        "-config", "openssl.cnf", "-extensions", "authority", "-keyout", "\(authority).key", "-out", "\(authority).crt")
        }
        // For fingerprints: certificates that stand alone, signed by nobody else.
        for (name, mark) in [("alone-server", Mark.server), ("alone-unmarked", .none)] {
            try openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2", "-subj", "/CN=\(name).example",
                        "-config", "openssl.cnf", "-extensions", mark.rawValue, "-keyout", "\(name).raw", "-out", "\(name).crt")
            try openssl("pkcs8", "-topk8", "-nocrypt", "-in", "\(name).raw", "-out", "\(name).key")
        }
        for (name, mark, authority, bits, hash) in [
            ("server", Mark.server, "ca", 2_048, "sha256"), ("old-server", .oldServer, "ca", 2_048, "sha256"),
            ("client", .client, "ca", 2_048, "sha256"), ("unmarked", .none, "ca", 2_048, "sha256"),
            ("foreign-client", .client, "other-ca", 2_048, "sha256"), ("short-server", .server, "ca", 1_024, "sha256"),
            ("sha1-server", .server, "ca", 2_048, "sha1"), ("short-client", .client, "ca", 1_024, "sha256"),
        ] {
            try openssl("req", "-newkey", "rsa:\(bits)", "-nodes", "-subj", "/CN=\(name).example", "-config", "openssl.cnf",
                        "-keyout", "\(name).raw", "-out", "\(name).csr")
            try openssl("pkcs8", "-topk8", "-nocrypt", "-in", "\(name).raw", "-out", "\(name).key")
            try openssl("x509", "-req", "-\(hash)", "-days", "2", "-in", "\(name).csr", "-CA", "\(authority).crt",
                        "-CAkey", "\(authority).key", "-CAcreateserial", "-extfile", "openssl.cnf",
                        "-extensions", mark.rawValue, "-out", "\(name).crt")
        }
        for name in ["control", "other-control"] {
            var bytes = [UInt8](repeating: 0, count: 256)
            arc4random_buf(&bytes, bytes.count)
            let lines = stride(from: 0, to: 256, by: 16).map { row in
                bytes[row..<row + 16].map { String(format: "%02x", $0) }.joined()
            }
            try Data("""
            -----BEGIN OpenVPN Static key V1-----
            \(lines.joined(separator: "\n"))
            -----END OpenVPN Static key V1-----

            """.utf8).write(to: folder.appending(path: "\(name).key"))
        }
    }

    func text(_ name: String) throws -> String {
        try String(contentsOf: folder.appending(path: name), encoding: .utf8)
    }

    func bytes(_ name: String) throws -> [UInt8] { Array(try Data(contentsOf: folder.appending(path: name))) }

    /// SHA-256 of a certificate, as pairs of hex digits with colons.
    func fingerprint(_ name: String) throws -> String {
        let body = try text(name).split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        let certificate = try #require(Data(base64Encoded: body))
        return SHA256.hash(data: certificate).map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    func remove() { try? FileManager.default.removeItem(at: folder) }

    private func openssl(_ arguments: String...) throws {
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/openssl")
        process.arguments = arguments
        process.currentDirectoryURL = folder
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        try #require(process.terminationStatus == 0, "openssl \(arguments.first ?? "") failed")
    }
}

/// The server from TestServer/build.sh on the loopback address. It opens no
/// tunnel interface and changes no route.
final class TestServer {
    let port: UInt16
    private let process = Process()
    private let log: URL
    private let configuration: URL

    /// The loopback address as text.
    static let address = String(cString: inet_ntoa(in_addr(s_addr: INADDR_LOOPBACK.bigEndian)))
    static let program: String? = ProcessInfo.processInfo.environment["ZEO_OPENVPN_TEST_SERVER"]

    init(_ keys: TestKeys, certificate: String = "server", tcp: Bool = false, options: [String] = []) throws {
        let program = try #require(Self.program, "set ZEO_OPENVPN_TEST_SERVER to the output of TestServer/build.sh")
        port = try Self.freePort(tcp: tcp)
        log = keys.folder.appending(path: "server-\(port).log")
        configuration = keys.folder.appending(path: "server-\(port).conf")
        let lines = [
            "local \(Self.address)", "port \(port)", "proto \(tcp ? "tcp-server" : "udp")", "dev tun", "topology subnet",
            "server 198.51.100.0 255.255.255.0", "client-to-client", "duplicate-cn",
            "ifconfig-noexec", "route-noexec", "dh none", "verb 4", "keepalive 1 20",
            "ca ca.crt", "cert \(certificate).crt", "key \(certificate).key",
        ] + options
        try Data((lines.joined(separator: "\n") + "\n").utf8).write(to: configuration)
        process.executableURL = URL(filePath: program)
        process.arguments = ["--cd", keys.folder.path, "--config", configuration.path, "--log", log.path]
        process.environment = [:]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        let deadline = ContinuousClock.now + .seconds(20)
        while !logText.contains("Initialization Sequence Completed") {
            guard process.isRunning, ContinuousClock.now < deadline else {
                process.terminate()
                throw Failure(log: logText)
            }
            usleep(20_000)
        }
    }

    struct Failure: Error { let log: String }

    var logText: String { (try? String(contentsOf: log, encoding: .utf8)) ?? "" }

    /// The server starts over inside its process and tells its clients.
    func restart() { kill(process.processIdentifier, SIGUSR1) }

    /// The server reads its configuration again, with one more line.
    func reload(adding line: String) throws {
        let text = try String(contentsOf: configuration, encoding: .utf8)
        try Data((text + line + "\n").utf8).write(to: configuration)
        kill(process.processIdentifier, SIGHUP)
    }

    func stop() {
        guard process.isRunning else { return }
        process.terminate()
        process.waitUntilExit()
    }

    /// Another program could take the port before the server does. Then the
    /// server does not start, and the test says so.
    private static func freePort(tcp: Bool) throws -> UInt16 {
        let descriptor = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0)
        try #require(descriptor >= 0)
        defer { close(descriptor) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, length) == 0 && getsockname(descriptor, $0, &length) == 0
            }
        }
        try #require(bound)
        return UInt16(bigEndian: address.sin_port)
    }
}
