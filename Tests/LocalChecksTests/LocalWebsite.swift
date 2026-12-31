import Darwin
import Foundation
import Security
import TestFolders
import Testing
@testable import LocalChecks

/// A server on the loopback address that takes any number of connections and
/// answers each with the same bytes, whatever is asked.
final class LocalServer: @unchecked Sendable {
    enum Step: Equatable {
        case request, wrote, notWritten
        /// The other side ended the connection before the end of a header.
        case left
        /// The read failed for another reason, or nothing came in time.
        case noEnd
    }

    enum After {
        case close, wait
        /// Reads one more request and answers it as a page.
        case follow
    }

    private let socket: LocalSocket
    private let lock = NSLock()
    private var peers: [Int32] = []
    private var requests: [String] = []
    private var steps: [Step] = []
    private var isOver = false
    private var bytes = 0

    var port: UInt16 { socket.port }
    /// How much has come so far, also of a request that is not complete.
    var bytesReceived: Int { lock.withLock { bytes } }
    var connections: Int { lock.withLock { peers.count } }
    /// What happened, in order.
    var happened: [Step] { lock.withLock { steps } }
    /// What each connection sent, up to the end of its header.
    var received: [String] { lock.withLock { requests } }

    init(_ parts: [String] = [], then after: After = .close) throws {
        socket = try LocalSocket(type: SOCK_STREAM)
        guard listen(socket.descriptor, 8) == 0 else { throw POSIXError(.EADDRNOTAVAIL) }
        let descriptor = socket.descriptor
        Thread.detachNewThread { [weak self] in
            while true {
                var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
                let count = poll(&ready, 1, 50)
                guard let self, !self.lock.withLock({ self.isOver }) else { return }
                guard count == 1 else { continue }
                let peer = accept(descriptor, nil, nil)
                guard peer >= 0 else { return }
                self.lock.withLock { self.peers.append(peer) }
                Thread.detachNewThread { [weak self] in self?.answer(peer, parts, after) }
            }
        }
    }

    private func answer(_ peer: Int32, _ parts: [String], _ after: After) {
        var on: Int32 = 1
        setsockopt(peer, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var limit = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        readRequest(peer)
        for part in parts {
            let isWhole = send(peer, part, part.utf8.count, 0) == part.utf8.count
            lock.withLock { steps.append(isWhole ? .wrote : .notWritten) }
            usleep(20_000)
        }
        if after == .follow {
            readRequest(peer)
            let page = "HTTP/1.1 200 OK\r\n\r\n"
            _ = send(peer, page, page.utf8.count, 0)
        }
        if after != .wait { shutdown(peer, SHUT_RDWR) }
    }

    private func readRequest(_ peer: Int32) {
        var text = "", buffer = [UInt8](repeating: 0, count: 4096)
        var step = Step.request
        while !text.hasSuffix("\r\n\r\n") {
            let count = recv(peer, &buffer, buffer.count, 0)
            guard count > 0 else {
                step = count == 0 || errno == ECONNRESET ? .left : .noEnd
                break
            }
            lock.withLock { bytes += count }
            text += String(decoding: buffer.prefix(count), as: UTF8.self)
        }
        lock.withLock {
            requests.append(text)
            steps.append(step)
        }
    }

    deinit {
        lock.withLock {
            isOver = true
            for peer in peers { close(peer) }
        }
    }
}

/// A proxy on the loopback address that agrees to everything and then answers as a
/// page would, so that a request that comes through it is seen.
final class LocalProxy: @unchecked Sendable {
    private let server: LocalServer
    var port: UInt16 { server.port }
    var received: [String] { server.received }
    var happened: [LocalServer.Step] { server.happened }
    init() throws { server = try LocalServer(["HTTP/1.1 200 Connection established\r\n\r\n"], then: .follow) }
}

/// Certificates made for one test, in a folder of their own. Nothing is added to
/// a keychain.
final class TestCertificates {
    struct Failure: Error { let output: String }

    let folder: URL

    init() throws {
        folder = TestFolders.run.appendingPathComponent("zeo-website-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    }

    deinit { try? FileManager.default.removeItem(at: folder) }

    func path(_ name: String) -> String { folder.appendingPathComponent(name).path }

    private func openssl(_ arguments: [String]) throws {
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = arguments
        process.currentDirectoryURL = folder
        (process.standardOutput, process.standardError, process.standardInput) = (pipe, pipe, FileHandle.nullDevice)
        try process.run()
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw Failure(output: output) }
    }

    /// Makes `name`.pem and `name`.key, signed by `issuer` or by itself.
    func make(_ name: String, issuer: String? = nil, isExpired: Bool = false, _ extensions: String...) throws {
        let settings = "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Test \(name) \(UUID().uuidString)\n[ext]\n" + extensions.joined(separator: "\n") + "\n"
        try Data(settings.utf8).write(to: folder.appendingPathComponent(name + ".cnf"))
        try openssl(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-config", name + ".cnf", "-keyout", name + ".key", "-out", name + ".csr"])
        if isExpired, let issuer {
            // The simpler command below cannot make one that has already ended.
            let settings = "[ca]\ndefault_ca=d\n[d]\ndatabase=index.txt\nserial=serial\nnew_certs_dir=.\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n"
            for (file, text) in [("ca.cnf", settings), ("index.txt", ""), ("serial", "1000\n")] {
                try Data(text.utf8).write(to: folder.appendingPathComponent(file))
            }
            return try openssl(["ca", "-batch", "-notext", "-config", "ca.cnf", "-extfile", name + ".cnf", "-extensions", "ext", "-cert", issuer + ".pem",
                                "-keyfile", issuer + ".key", "-in", name + ".csr", "-startdate", "20250101000000Z", "-enddate", "20250201000000Z", "-out", name + ".pem"])
        }
        let signer = issuer.map { ["-CA", $0 + ".pem", "-CAkey", $0 + ".key"] } ?? ["-signkey", name + ".key"]
        let serial = String(Int.random(in: 1 ..< .max))
        try openssl(["x509", "-req", "-sha256", "-in", name + ".csr", "-days", "30", "-set_serial", serial, "-extfile", name + ".cnf", "-extensions", "ext",
                  "-out", name + ".pem"] + signer)
    }

    func issuer(_ name: String, issuer: String? = nil) throws {
        try make(name, issuer: issuer, "basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign", "subjectKeyIdentifier=hash")
    }

    func server(_ name: String, for host: String, issuer: String, isExpired: Bool = false, _ more: String...) throws {
        let kind = host.allSatisfy { $0.isNumber || $0 == "." } ? "IP" : "DNS"
        let all = ["subjectAltName=\(kind):\(host)", "extendedKeyUsage=serverAuth", "keyUsage=critical,digitalSignature,keyEncipherment"] + more
        try make(name, issuer: issuer, isExpired: isExpired, all.joined(separator: "\n"))
    }

    func certificate(_ name: String) throws -> SecCertificate {
        let text = try String(contentsOf: folder.appendingPathComponent(name + ".pem"), encoding: .utf8)
        let lines = text.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        guard let data = Data(base64Encoded: lines), let certificate = SecCertificateCreateWithData(nil, data as CFData) else { throw Failure(output: text) }
        return certificate
    }
}

/// A TLS server on the loopback address, in a process of its own, because a server
/// identity in this one would have to go through a keychain.
final class LocalTLSServer {
    struct Failure: Error {}
    enum Kind: String {
        case new
        /// TLS 1.0 and 1.1 only.
        case old
        /// Asks for a client certificate, and goes on without one.
        case asks
    }

    private static let program = """
    import socket, ssl, sys
    certificate, key, newest = sys.argv[1:4]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    if newest == "old":
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1
    if newest == "asks":
        context.verify_mode = ssl.CERT_OPTIONAL
        context.load_verify_locations(certificate)
    names = []
    context.sni_callback = lambda s, name, c: names.append(name)
    listener = socket.create_server(("localhost", 0), family=socket.AF_INET)
    print(listener.getsockname()[1], flush=True)
    while True:
        peer, _ = listener.accept()
        peer.settimeout(10)
        try:
            with context.wrap_socket(peer, server_side=True) as s:
                text = b""
                while not text.endswith(b"\\r\\n\\r\\n"):
                    part = s.recv(4096)
                    if not part: break
                    text += part
                print("asked", names[-1], len(text), "none" if s.getpeercert(True) is None else "certificate", flush=True)
                s.sendall(b"HTTP/1.1 200 OK\\r\\n\\r\\n")
        except OSError as error:
            print("ended", flush=True)
    """

    private let process = Process()
    private let output = Pipe()
    private let ended = DispatchSemaphore(value: 0)
    let port: UInt16

    init(_ certificates: TestCertificates, _ name: String, kind: Kind = .new) throws {
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-I", "-c", Self.program, certificates.path(name + ".pem"), certificates.path(name + ".key"), kind.rawValue]
        (process.standardOutput, process.standardInput, process.standardError) = (output, FileHandle.nullDevice, FileHandle.nullDevice)
        process.terminationHandler = { [ended] _ in ended.signal() }
        try process.run()
        guard let line = Self.line(output), let port = UInt16(line) else {
            process.terminate()
            throw Failure()
        }
        self.port = port
    }

    /// What the server says about the next connection: "asked" with the name, the
    /// length of the request and whether a client certificate came, or "ended".
    func next() -> String? { Self.line(output) }

    private static func line(_ pipe: Pipe) -> String? {
        var bytes: [UInt8] = []
        let descriptor = pipe.fileHandleForReading.fileDescriptor
        while true {
            var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            var byte: UInt8 = 0
            guard poll(&ready, 1, 20_000) == 1, read(descriptor, &byte, 1) == 1 else { return nil }
            if byte == UInt8(ascii: "\n") { return String(decoding: bytes, as: UTF8.self) }
            bytes.append(byte)
        }
    }

    /// Not `waitUntilExit`: a test goes on after an `await`, maybe on another
    /// thread than the one that started the server, and can then wait forever.
    deinit {
        process.terminate()
        if ended.wait(timeout: .now() + 10) == .timedOut { Issue.record("the TLS server did not end") }
    }
}
