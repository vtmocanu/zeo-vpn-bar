import Foundation
import Testing
import VPNCore
@testable import OpenVPNImport

/// Certificates and keys made for one test run. None is in the repository.
struct ImportKeys {
    static let shared = Result { try ImportKeys() }

    let texts: [String: String]

    subscript(_ name: String) -> String { texts[name] ?? "" }

    private init() throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: "openvpn-import-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: folder) }

        func openssl(_ arguments: String...) throws {
            let process = Process()
            process.executableURL = URL(filePath: "/usr/bin/openssl")
            process.arguments = arguments
            process.currentDirectoryURL = folder
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else { throw CocoaError(.executableLoad) }
        }
        func own(_ name: String, bits: Int = 2_048, hash: String = "sha256") throws {
            try openssl("req", "-x509", "-newkey", "rsa:\(bits)", "-nodes", "-\(hash)", "-days", "30", "-subj", "/CN=Example \(name)",
                        "-keyout", "\(name).key", "-out", "\(name).crt")
        }
        func signed(_ name: String, hash: String, subject: String? = nil) throws {
            try openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Example \(subject ?? name)",
                        "-keyout", "\(name).key", "-out", "\(name).csr")
            try openssl("x509", "-req", "-\(hash)", "-days", "30", "-in", "\(name).csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                        "-set_serial", "2", "-out", "\(name).crt")
        }
        try own("ca")
        try own("short", bits: 1_024)
        try own("old-root", hash: "sha1")
        try signed("client", hash: "sha256")
        try signed("sha1", hash: "sha1")
        // The authority with a new key, signed with its old one.
        try signed("next-ca", hash: "sha256", subject: "ca")
        try openssl("rsa", "-in", "client.key", "-out", "client-rsa.key")
        try openssl("rsa", "-in", "client.key", "-aes256", "-passout", "pass:example", "-out", "client-old-locked.key")
        try openssl("pkcs8", "-topk8", "-in", "client.key", "-v2", "aes-256-cbc", "-passout", "pass:example", "-out", "client-locked.key")
        try openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ec.key")
        try openssl("req", "-new", "-x509", "-key", "ec.key", "-sha256", "-days", "30", "-subj", "/CN=Example EC", "-out", "ec.crt")

        var texts: [String: String] = [:]
        for file in try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) {
            texts[file.lastPathComponent] = try String(contentsOf: file, encoding: .utf8)
        }
        self.texts = texts
    }

    /// 2048 bits in the form of a static key. Not a key of anything.
    static let staticKey: String = {
        let label = "OpenVPN Static key V1"
        let line = String(repeating: "0123456789abcdef", count: 2)
        return "-----BEGIN \(label)-----\n" + String(repeating: line + "\n", count: 16) + "-----END \(label)-----\n"
    }()
}

/// A file with everything it needs. `extra` lines come before the blocks.
func file(_ extra: String..., without: Set<String> = [], blocks: [String: String]? = nil) throws -> String {
    let keys = try ImportKeys.shared.get()
    let lines = [
        ("client", "client"), ("dev", "dev tun"), ("remote", "remote vpn.example.com 1194 udp"),
        ("remote-cert-tls", "remote-cert-tls server"),
    ].filter { !without.contains($0.0) }.map(\.1)
    let blocks = blocks ?? ["ca": keys["ca.crt"], "cert": keys["client.crt"], "key": keys["client.key"]]
    return (lines + extra).joined(separator: "\n") + "\n" + blocks.filter { !without.contains($0.key) }
        .sorted { $0.key < $1.key }.map { "<\($0.key)>\n\($0.value)</\($0.key)>\n" }.joined()
}

func settings(_ text: String) throws -> OpenVPNSettings {
    let file = try OpenVPNFile(SecretBytes(copying: Array(text.utf8)))
    return try file.finish().settings
}

func refusals(_ text: String) -> [OpenVPNRefusal] { refusals(Array(text.utf8)) }

func refusals(_ bytes: [UInt8]) -> [OpenVPNRefusal] {
    do throws(OpenVPNRefusals) {
        let file = try OpenVPNFile(SecretBytes(copying: bytes))
        _ = try file.finish()
        return []
    } catch { return error.refusals }
}

func reasons(_ text: String) -> [OpenVPNRefusal.Reason] { refusals(text).map(\.reason) }

/// The same numbers in every run, so that a failure can be repeated.
struct FixedNumbers: RandomNumberGenerator {
    private var state: UInt64 = 125

    mutating func next() -> UInt64 {
        state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
        return state ^ (state >> 33)
    }
}
