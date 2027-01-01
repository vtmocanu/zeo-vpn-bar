import CryptoKit
import Darwin
import Foundation
import os
import Testing

/// Certificates and keys made for one test run by the Mac's own openssl.
struct TestKeys {
    enum Mark: String { case server, client, oldServer, none }

    /// Of locked-client.key.
    static let passphrase = "key passphrase"

    let folder: URL

    init() throws {
        folder = FileManager.default.temporaryDirectory.appending(path: "zeo-openvpn-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        _ = Self.removal
        Self.folders.withLock { [folder] in $0.append(folder) }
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
        try openssl("pkcs8", "-topk8", "-v2", "aes-256-cbc", "-passout", "pass:\(Self.passphrase)", "-in", "client.raw",
                    "-out", "locked-client.key")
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

    /// The keys that a whole suite shares go with the process.
    private static let folders = OSAllocatedUnfairLock<[URL]>(initialState: [])
    private static let removal: Void = {
        atexit { for folder in TestKeys.folders.withLock({ $0 }) { try? FileManager.default.removeItem(at: folder) } }
    }()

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
    /// Nil unless the server asks for a user name and a password.
    let desk: SignInDesk?

    /// The loopback address as text.
    static let address = String(cString: inet_ntoa(in_addr(s_addr: INADDR_LOOPBACK.bigEndian)))
    static let program: String? = ProcessInfo.processInfo.environment["ZEO_OPENVPN_TEST_SERVER"]

    init(_ keys: TestKeys, certificate: String = "server", tcp: Bool = false, oneClient: Bool = false, pings: Bool = true, options: [String] = [],
         signIn: ((SignInDesk.Request) -> SignInDesk.Answer)? = nil) throws {
        let program = try #require(Self.program, "set ZEO_OPENVPN_TEST_SERVER to the output of TestServer/build.sh")
        port = try Self.freePort(tcp: tcp)
        log = keys.folder.appending(path: "server-\(port).log")
        configuration = keys.folder.appending(path: "server-\(port).conf")
        let lines = [
            "local \(Self.address)", "port \(port)", "proto \(tcp ? "tcp-server" : "udp")", "dev tun", "topology subnet",
            "server 198.51.100.0 255.255.255.0", "client-to-client",
            "ifconfig-noexec", "route-noexec", "dh none", "verb 4",
            "ca ca.crt", "cert \(certificate).crt", "key \(certificate).key",
        ] + (pings ? ["keepalive 1 20"] : []) + (oneClient ? [] : ["duplicate-cn"]) + options + (signIn == nil ? [] : ["management \(SignInDesk.name) unix", "management-client-auth"])
        try Data((lines.joined(separator: "\n") + "\n").utf8).write(to: configuration)
        process.executableURL = URL(filePath: program)
        process.arguments = ["--cd", keys.folder.path, "--config", configuration.path, "--log", log.path]
        process.environment = [:]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        let deadline = ContinuousClock.now + .seconds(20)
        let logFile = self.log
        func logText() -> String { (try? String(contentsOf: logFile, encoding: .utf8)) ?? "" }
        while !logText().contains("Initialization Sequence Completed") {
            guard process.isRunning, ContinuousClock.now < deadline else {
                process.terminate()
                throw Failure(log: logText())
            }
            usleep(20_000)
        }
        do { desk = try signIn.map { try SignInDesk(in: keys.folder, answer: $0) } } catch {
            process.terminate()
            throw error
        }
    }

    struct Failure: Error { let log: String }

    var logText: String { (try? String(contentsOf: log, encoding: .utf8)) ?? "" }

    /// The server starts over inside its process and tells its clients.
    func restart() { #expect(kill(process.processIdentifier, SIGUSR1) == 0) }

    /// The server says and hears nothing, as when the network is gone.
    func freeze() { #expect(kill(process.processIdentifier, SIGSTOP) == 0) }
    func thaw() { #expect(kill(process.processIdentifier, SIGCONT) == 0) }

    /// The server reads its configuration again, with one more line.
    func reload(adding line: String) throws {
        let text = try String(contentsOf: configuration, encoding: .utf8)
        try Data((text + line + "\n").utf8).write(to: configuration)
        #expect(kill(process.processIdentifier, SIGHUP) == 0)
    }

    func stop() {
        guard process.isRunning else { return }
        // A frozen one would not end. It can be gone by now, too.
        kill(process.processIdentifier, SIGCONT)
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

/// Records what each client signs in with, and answers for the server, over the
/// server's management socket.
final class SignInDesk: @unchecked Sendable {
    struct Request: Equatable { let username: String, password: String }
    enum Answer { case accept, refuse, ask(String), wait }

    /// Short, and relative to the server's folder: a socket's path has 103 bytes
    /// at most.
    static let name = "m"

    private let descriptor: Int32
    private let lock = NSLock()
    private var received: [Request] = []
    private var last = ""
    private var hasEnded = false
    private let endAnswer = DispatchSemaphore(value: 0)

    var requests: [Request] { lock.withLock { received } }

    /// Ends the last client's connection for good. True when the server says
    /// that it did.
    func endTheClient() -> Bool {
        let client = lock.withLock {
            hasEnded = false
            return last
        }
        say("client-kill \(client) HALT")
        return endAnswer.wait(timeout: .now() + 10) == .success && lock.withLock { hasEnded }
    }

    init(in folder: URL, answer: @escaping (Request) -> Answer) throws {
        let path = Array(folder.appending(path: Self.name).path.utf8)
        var address = sockaddr_un()
        try #require(path.count < MemoryLayout.size(ofValue: address.sun_path))
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path) }
        descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        try #require(descriptor >= 0)
        let isOpen = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0
            }
        }
        try #require(isOpen)
        let box = Box(answer)
        Thread.detachNewThread { [self] in serve(box) }
    }

    private final class Box: @unchecked Sendable {
        let answer: (Request) -> Answer
        init(_ answer: @escaping (Request) -> Answer) { self.answer = answer }
    }

    /// Until the server is gone.
    private func serve(_ box: Box) {
        var text = "", client = "", username = "", password = ""
        var buffer = [UInt8](repeating: 0, count: 4_096)
        while true {
            let count = read(descriptor, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { break }
            text += String(decoding: buffer.prefix(count).filter { $0 != 0x0D }, as: UTF8.self)
            while let end = text.firstIndex(of: "\n") {
                let line = String(text[..<end])
                text = String(text[text.index(after: end)...])
                if line.hasPrefix("SUCCESS: client-kill") || line.hasPrefix("ERROR: client-kill") {
                    lock.withLock { hasEnded = line.hasPrefix("SUCCESS") }
                    endAnswer.signal()
                }
                for start in [">CLIENT:CONNECT,", ">CLIENT:REAUTH,"] where line.hasPrefix(start) {
                    client = line.dropFirst(start.count).replacingOccurrences(of: ",", with: " ")
                    (username, password) = ("", "")
                }
                if line.hasPrefix(">CLIENT:ENV,username=") { username = String(line.dropFirst(21)) }
                if line.hasPrefix(">CLIENT:ENV,password=") { password = String(line.dropFirst(21)) }
                guard line == ">CLIENT:ENV,END", !client.isEmpty else { continue }
                let request = Request(username: username, password: password)
                lock.withLock {
                    received.append(request)
                    last = String(client.prefix { $0 != " " })
                }
                switch box.answer(request) {
                case .accept: say("client-auth-nt \(client)")
                case .wait: break
                case .refuse: say("client-deny \(client) \"no\"")
                case .ask(let question): say("client-deny \(client) \"question\" \"\(question)\"")
                }
                client = ""
            }
        }
        close(descriptor)
    }

    private func say(_ line: String) {
        let bytes = Array((line + "\n").utf8)
        _ = write(descriptor, bytes, bytes.count)
    }
}
