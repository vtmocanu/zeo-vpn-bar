import Foundation

/// One framed command from the runner.
public enum BrokerCommand: Equatable, Sendable {
    case next(String)
    case abort
    /// `abort keep-evidence <code>`: the runner found a restoration
    /// difference or an unconfirmed change the broker cannot see, so the
    /// session ends as a safety stop that keeps the bundle and the note,
    /// whatever the broker's own comparison says.
    case abortKeepingEvidence(String)
    case invalid
    case oversize
    case endOfInput
}

/// What arrives on the broker's standard input, in order.
public enum BrokerInput: Equatable, Sendable {
    /// The manifest body, exactly the length its header named.
    case manifest([UInt8])
    case command(BrokerCommand)
}

/// Splits the broker's standard input into the manifest and command lines.
///
/// The stream begins with one header line `manifest <length>\n` (length 1 to
/// 65536, decimal, no leading zero) followed by exactly that many bytes. After
/// it come newline-terminated command lines of at most 256 bytes including the
/// newline: `next <token>` (token: 1 to 64 of `a-z`, `0-9`, `-`), `abort`, or
/// `abort keep-evidence <code>` (code: the same alphabet and length as a token).
/// Any other line is `invalid`, a line past the cap is `oversize`, and both
/// end the stream: after them, and after end of input, nothing more is
/// produced. A bad header ends the stream the same way.
public struct BrokerInputFramer: Sendable {
    public static let maximumLineBytes = 256
    public static let maximumHeaderBytes = 32
    public static let maximumTokenBytes = 64

    private enum State: Sendable {
        case header
        case manifestBody(remaining: Int)
        case commands
        case closed
    }

    private var state = State.header
    private var pending: [UInt8] = []

    public init() {}

    /// For the staged broker after its re-exec: the first process already
    /// read the manifest from this same pipe, so the stream continues with
    /// command lines. `false` is the same as `init()`.
    public init(manifestReceived: Bool) {
        if manifestReceived { state = .commands }
    }

    /// Feeds bytes read from the pipe and returns every complete input.
    public mutating func feed(_ bytes: some Sequence<UInt8>) -> [BrokerInput] {
        var out: [BrokerInput] = []
        for byte in bytes {
            switch state {
            case .closed:
                return out
            case .header:
                if byte == UInt8(ascii: "\n") {
                    if let length = Self.parseHeader(pending) {
                        state = .manifestBody(remaining: length)
                    } else {
                        state = .closed
                        out.append(.command(.invalid))
                    }
                    pending.removeAll(keepingCapacity: true)
                } else {
                    pending.append(byte)
                    if pending.count >= Self.maximumHeaderBytes {
                        state = .closed
                        out.append(.command(.oversize))
                    }
                }
            case .manifestBody(let remaining):
                pending.append(byte)
                if remaining == 1 {
                    out.append(.manifest(pending))
                    pending.removeAll(keepingCapacity: true)
                    state = .commands
                } else {
                    state = .manifestBody(remaining: remaining - 1)
                }
            case .commands:
                if byte == UInt8(ascii: "\n") {
                    let command = Self.parseCommand(pending)
                    pending.removeAll(keepingCapacity: true)
                    out.append(.command(command))
                    if command == .invalid { state = .closed }
                } else {
                    pending.append(byte)
                    // The newline counts toward the cap, so a line that has
                    // reached it without one can never be valid.
                    if pending.count >= Self.maximumLineBytes {
                        state = .closed
                        out.append(.command(.oversize))
                    }
                }
            }
        }
        return out
    }

    /// The pipe closed. A partial line is dropped: only end of input counts.
    public mutating func finish() -> [BrokerInput] {
        if case .closed = state { return [] }
        state = .closed
        pending.removeAll()
        return [.command(.endOfInput)]
    }

    static func parseHeader(_ line: [UInt8]) -> Int? {
        let prefix = Array("manifest ".utf8)
        guard line.count > prefix.count, line.starts(with: prefix) else { return nil }
        let digits = line.dropFirst(prefix.count)
        guard digits.first != UInt8(ascii: "0"),
              digits.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }),
              let length = Int(String(decoding: digits, as: UTF8.self)),
              length >= 1, length <= SessionManifest.maximumBytes else { return nil }
        return length
    }

    static func parseCommand(_ line: [UInt8]) -> BrokerCommand {
        if line == Array("abort".utf8) { return .abort }
        if let code = token(after: "abort keep-evidence ", in: line) { return .abortKeepingEvidence(code) }
        if let token = token(after: "next ", in: line) { return .next(token) }
        return .invalid
    }

    /// The token after `prefix` when the rest of the line is exactly one.
    private static func token(after prefix: String, in line: [UInt8]) -> String? {
        let prefix = Array(prefix.utf8)
        guard line.starts(with: prefix) else { return nil }
        let token = line.dropFirst(prefix.count)
        guard !token.isEmpty, token.count <= maximumTokenBytes, token.allSatisfy(isTokenByte) else { return nil }
        return String(decoding: token, as: UTF8.self)
    }
}

private func isTokenByte(_ byte: UInt8) -> Bool {
    (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z"))
        || (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
        || byte == UInt8(ascii: "-")
}
