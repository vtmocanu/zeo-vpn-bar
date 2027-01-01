import Foundation

/// What the slot sends back for one request.
public enum LiveReply: Sendable, Equatable {
    /// An HTTP response, after which the connection closes.
    case http(status: Int, body: String, setCookie: String?, event: LiveGatewayEvent?)
    /// The CSTP response; the connection becomes a tunnel.
    case tunnel(headers: String)
}

/// The AnyConnect-compatible login of one slot. Single-threaded: only the
/// slot's own thread calls it.
///
/// A form response sets a one-time login cookie; an auth-reply is checked only
/// with a known, unexpired one, so every form round of one login (the
/// password, then a challenge where the slot asks one) shares the first
/// accept's deadline. A wrong password or answer ends that login with the
/// failure form. A successful login issues a random session token, and only
/// a token issued in this run opens the tunnel.
public final class LiveLoginExchange {
    static let loginCookie = "webvpnlogin"
    static let sessionCookie = "webvpn"

    private enum Round { case password, challenge, question(Int) }
    private struct PendingLogin {
        let startedAt: Int64
        var round: Round = .password
    }

    private let slot: LiveSlotConfiguration
    private let limits: LiveGatewayLimits
    private var pending: [String: PendingLogin] = [:]
    private var sessions: Set<String> = []

    public init(slot: LiveSlotConfiguration, limits: LiveGatewayLimits) {
        self.slot = slot
        self.limits = limits
    }

    public func reply(to request: LiveHTTPRequest, acceptedAt: Int64, now: Int64) -> LiveReply {
        switch request.method {
        case .connect:
            guard let token = request.cookies[Self.sessionCookie], sessions.contains(token) else {
                return .http(status: 401, body: "", setCookie: nil, event: nil)
            }
            return .tunnel(headers: tunnelHeaders)
        case .get, .post:
            guard request.path == "/" else { return .http(status: 404, body: "", setCookie: nil, event: nil) }
        }
        guard let reply = Self.parseReply(request.body) else {
            return .http(status: 400, body: "", setCookie: nil, event: nil)
        }
        guard reply.type == "auth-reply" else { return form(startedAt: acceptedAt, now: now, failed: false) }
        guard let nonce = request.cookies[Self.loginCookie], let login = pending.removeValue(forKey: nonce) else {
            // No live login to continue: start a new one.
            return form(startedAt: acceptedAt, now: now, failed: false)
        }
        // An expired login is refused, not silently restarted.
        guard now - login.startedAt <= limits.loginMilliseconds else {
            return form(startedAt: acceptedAt, now: now, failed: true)
        }
        switch login.round {
        case .password:
            guard reply.answer == nil, reply.username == slot.username, reply.password == slot.password else {
                return form(startedAt: login.startedAt, now: now, failed: true)
            }
            if slot.challengeAnswer != nil {
                return form(PendingLogin(startedAt: login.startedAt, round: .challenge), now: now, body: challengeForm)
            }
            if !slot.questions.isEmpty { return question(0, of: login, now: now) }
        case .challenge:
            guard reply.username == nil, reply.password == nil, let answer = reply.answer,
                  answer == slot.challengeAnswer else {
                return form(startedAt: login.startedAt, now: now, failed: true)
            }
        case .question(let index):
            guard slot.questions[index].accepts(reply) else {
                return form(startedAt: login.startedAt, now: now, failed: true)
            }
            if index + 1 < slot.questions.count { return question(index + 1, of: login, now: now) }
        }
        // Begins with a known word, so that a search can find the cookie of a
        // test sign-in without being told the cookie.
        let token = "zeofixturecookie" + Self.randomToken()
        sessions.insert(token)
        return .http(status: 200, body: Self.complete(token: token), setCookie: nil, event: .loginAccepted)
    }

    private func question(_ index: Int, of login: PendingLogin, now: Int64) -> LiveReply {
        form(PendingLogin(startedAt: login.startedAt, round: .question(index)), now: now,
             body: slot.questions[index].form(slot: slot.name))
    }

    private func form(startedAt: Int64, now: Int64, failed: Bool) -> LiveReply {
        form(PendingLogin(startedAt: startedAt), now: now, body: loginForm(failed: failed), event: failed ? .loginRefused : nil)
    }

    /// Records the next round under a fresh one-time cookie and sends its form.
    private func form(_ login: PendingLogin, now: Int64, body: String, event: LiveGatewayEvent? = nil) -> LiveReply {
        pending = pending.filter { now - $0.value.startedAt <= limits.loginMilliseconds }
        let nonce = Self.randomToken()
        // Bounded: at most one pending login per counted attempt.
        if pending.count >= limits.attemptsPerSlot, let oldest = pending.min(by: { $0.value.startedAt < $1.value.startedAt }) {
            pending.removeValue(forKey: oldest.key)
        }
        pending[nonce] = login
        return .http(status: 200, body: body, setCookie: "\(Self.loginCookie)=\(nonce)", event: event)
    }

    /// The challenge round: one field, never filled in by the client. It is
    /// not named `answer`, which the client library posts as `password`.
    private var challengeForm: String {
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
        <auth id="_challenge"><title>Fixture Gateway \(slot.name)</title>
        <message>Enter the fixture code.</message>
        <form method="post" action="/">
        <input type="password" name="code" label="Fixture code:"/>
        </form></auth></config-auth>
        """
    }

    private func loginForm(failed: Bool) -> String {
        let error = failed ? "<error id=\"88\" param1=\"\" param2=\"\">Login failed.</error>\n" : ""
        return """
        <?xml version="1.0" encoding="UTF-8"?>
        <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
        <auth id="main"><title>Fixture Gateway \(slot.name)</title>
        \(error)<form method="post" action="/">
        <input type="text" name="username" label="Username:"/>
        <input type="password" name="password" label="Password:"/>
        </form></auth></config-auth>
        """
    }

    private static func complete(token: String) -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <config-auth client="vpn" type="complete" aggregate-auth-version="2">
        <session-token>\(token)</session-token><auth id="success"/></config-auth>
        """
    }

    private var tunnelHeaders: String {
        "X-CSTP-Version: 1\r\nX-CSTP-Address: \(slot.address)\r\nX-CSTP-Netmask: \(slot.netmask)\r\n"
            + "X-CSTP-MTU: 1400\r\nX-CSTP-Keepalive: \(limits.keepaliveSeconds)\r\nX-CSTP-DPD: \(limits.dpdSeconds)\r\n"
            + "X-CSTP-Split-Include: \(slot.splitInclude)\r\n"
            + (slot.dns.map { "X-CSTP-DNS: \($0.server)\r\nX-CSTP-Split-DNS: \($0.domain)\r\n" } ?? "")
    }

    static func randomToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        arc4random_buf(&bytes, bytes.count)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    struct ParsedReply: Equatable {
        var type: String?
        var username: String?
        var password: String?
        var answer: String?
        /// What was chosen in a list; one sent twice matches no choice.
        var choice: String?
    }

    /// An empty body is an initial request. Anything but the plain UTF-8
    /// form is refused before parsing (``LiveXMLBody``), and external
    /// entities are never resolved.
    static func parseReply(_ body: [UInt8]) -> ParsedReply? {
        if body.isEmpty { return ParsedReply() }
        guard let document = LiveXMLBody.utf8Document(body) else { return nil }
        let parser = XMLParser(data: Data(document))
        parser.shouldResolveExternalEntities = false
        let collector = ReplyCollector()
        parser.delegate = collector
        guard parser.parse(), !collector.invalid else { return nil }
        return collector.reply
    }
}

private final class ReplyCollector: NSObject, XMLParserDelegate {
    var reply = LiveLoginExchange.ParsedReply()
    var invalid = false
    private var path: [String] = []
    private var text = ""

    func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?,
                attributes: [String: String] = [:]) {
        if path.isEmpty {
            if name != "config-auth" { invalid = true }
            reply.type = attributes["type"]
        }
        path.append(name)
        text = ""
        if path.count > 16 { invalid = true; parser.abortParsing() }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        text += string
        if text.utf8.count > 1_024 { invalid = true; parser.abortParsing() }
    }

    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        if path.count == 3, path[1] == "auth" {
            switch name {
            case "username":
                if reply.username != nil { invalid = true }
                reply.username = text
            case "password":
                if reply.password != nil { invalid = true }
                reply.password = text
            case "code":
                if reply.answer != nil { invalid = true }
                reply.answer = text
            case "method":
                reply.choice = reply.choice == nil ? text : ""
            default: break
            }
        }
        path.removeLast()
        text = ""
    }
}

extension Array where Element == UInt8 {
    func contains(sequence: [UInt8]) -> Bool {
        guard !sequence.isEmpty, count >= sequence.count else { return false }
        for start in 0...(count - sequence.count) where self[start..<(start + sequence.count)].elementsEqual(sequence) {
            return true
        }
        return false
    }
}

/// The only XML form the fixture parses: what the client library sends.
/// Checked on the raw bytes before the parser sees them, so the parser can
/// only ever read UTF-8 and never infers another encoding.
public enum LiveXMLBody {
    /// The document without its optional UTF-8 byte order mark, or nil when:
    /// it does not then start with `<` (a second mark, or leading space); it
    /// is not valid UTF-8 (which also refuses UTF-16 and UTF-32 byte order
    /// marks); it holds a NUL (UTF-16 or UTF-32 without a mark); it holds a
    /// markup declaration or document type (`<!`, which also covers comments
    /// and CDATA, neither of which the client sends); it holds a processing
    /// instruction other than a leading XML declaration; or that declaration
    /// is not version 1.0 with an optional UTF-8 encoding and standalone flag.
    public static func utf8Document(_ body: [UInt8]) -> [UInt8]? {
        let bytes = body.starts(with: [0xEF, 0xBB, 0xBF]) ? Array(body.dropFirst(3)) : body
        guard bytes.first == UInt8(ascii: "<"), !bytes.contains(0), isValidUTF8(bytes),
              !bytes.contains(sequence: Array("<!".utf8)) else { return nil }
        let open = Array("<?".utf8)
        if bytes.starts(with: open) {
            guard let end = bytes.firstRange(of: Array("?>".utf8)),
                  isPlainDeclaration(Array(bytes[..<end.upperBound])) else { return nil }
            guard !Array(bytes[end.upperBound...]).contains(sequence: open) else { return nil }
        } else if bytes.contains(sequence: open) {
            return nil
        }
        return bytes
    }

    /// Decoding replaces each invalid sequence with U+FFFD, so only valid
    /// UTF-8 survives the round trip unchanged.
    static func isValidUTF8(_ bytes: [UInt8]) -> Bool {
        Array(String(decoding: bytes, as: UTF8.self).utf8) == bytes
    }

    /// `<?xml version="1.0"` then optionally `encoding="UTF-8"` (any case)
    /// and `standalone="yes"|"no"`, each after one space, with either quote.
    static func isPlainDeclaration(_ declaration: [UInt8]) -> Bool {
        let text = String(decoding: declaration, as: UTF8.self)
        let pattern = #/<\?xml version=(["'])1\.0\1(?: encoding=(["'])(?i:utf-8)\2)?(?: standalone=(["'])(?:yes|no)\3)? ?\?>/#
        return text.wholeMatch(of: pattern) != nil
    }
}
