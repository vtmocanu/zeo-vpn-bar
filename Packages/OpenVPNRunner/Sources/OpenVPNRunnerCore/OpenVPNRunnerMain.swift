import Darwin
import EngineRunnerProtocol
import Foundation
import OpenVPNChannel
import VPNCore

/// The program that the helper starts for one OpenVPN connection. The helper
/// names the server, its address and a number. The app sends the settings and
/// the keys, once it has seen that number in the greeting.
public enum OpenVPNRunnerMain {
    /// A start that is wrong or broken: no last event, so that the helper takes
    /// its path for a crash.
    static let fault: Int32 = 70

    public static func run() -> Never { exit(run(arguments: CommandLine.arguments)) }

    /// The helper always reads. When it does not for this long, the runner
    /// ends instead of waiting in a write that nothing else could end.
    private static let writePatience = timeval(tv_sec: 5, tv_usec: 0)

    /// `patience` covers the greeting and the whole start message. `watchers`
    /// is empty once the threads that use the two sockets are done.
    static func run(
        arguments: [String],
        socket: Int32 = EngineRunnerProtocolContract.socketDescriptor,
        tunnel: Int32 = EngineRunnerProtocolContract.tunnelDescriptor,
        channel: Int32 = EngineRunnerProtocolContract.channelDescriptor,
        patience: Duration = .seconds(20), watchers: DispatchGroup = DispatchGroup()
    ) -> Int32 {
        guard arguments.count == 2, arguments[1] == EngineRunnerProtocolContract.tunnelModeArgument else { return 64 }
        var limit = writePatience
        guard setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size)) == 0 else { return fault }
        do {
            var budget = RunnerStreamBudget()
            let start: OpenVPNStartCommand
            let command = try HelperLine.read(from: socket, budget: &budget)
            switch consume command {
            case .openVPNStart(let given): start = given
            case .stop:
                try HelperLine.write(.exited(.engineExited), to: socket)
                return 0
            case .tunnelStart: return fault
            case .reconnect: return fault
            }
            let brake = Brake(channel: channel, watchers: watchers)
            brake.watchHelper(on: socket, budget: budget)
            let end = try connect(start, socket: socket, tunnel: tunnel, channel: channel, patience: patience, brake: brake)
            guard let end, !brake.wasFault else { return fault }
            if let note = end.note { try HelperLine.write(note, to: socket) }
            try HelperLine.write(.exited(end.exitCode), to: socket)
            return 0
        } catch { return fault }
    }

    /// Nil when the start message is not for this runner.
    private static func connect(
        _ start: OpenVPNStartCommand, socket: Int32, tunnel: Int32, channel: Int32, patience: Duration, brake: Brake
    ) throws -> OpenVPNConnectionEnd? {
        guard let greeting = OpenVPNGreeting(lease: start.leaseID, attempt: start.attemptID, number: start.number) else { return nil }
        let deadline = ContinuousClock.now + patience
        let message: OpenVPNStartMessage
        do {
            try OpenVPNChannel.greet(greeting, on: channel, until: deadline)
            message = try OpenVPNChannel.receiveStart(from: channel, until: deadline)
        } catch OpenVPNChannelError.closed {
            // The app is gone, or it or the helper wants no connection any more.
            return .stopped
        } catch OpenVPNChannelError.cut where brake.isOn {
            return .stopped
        }
        guard message.isFor(start.server, transport: start.transport, trustDigest: start.trustDigest) else { return nil }
        brake.watchApp()

        let usesServerRoutes = message.usesServerRoutes
        let request = try OpenVPNStart(message, address: start.gatewayAddress)
        let voice = Voice(socket: socket, brake: brake)
        guard let connection = OpenVPNConnection(
            gateway: start.gatewayAddress, host: start.server.host, allowsCBC: request.allowsCBC, allowsCompression: request.compression?.needsConsent == true,
            usesServerRoutes: usesServerRoutes, tunnel: tunnel, onEvent: voice.say) else { return .other }
        brake.attach(connection)
        defer { brake.detach() }
        let end = connection.run(request).inRun(hadAnswer: voice.hadAnswer, wasUp: voice.wasUp)
        // Before the helper hears of the end: the app reads it then. When this
        // fails, the app says that it cannot show the question.
        if end == .challenge, let question = connection.takeQuestion() {
            try? OpenVPNChannel.leave(question: question, on: channel, until: .now + .seconds(5))
        }
        // Too, and the app then says it without the server's words.
        if end == .unreadableExclusion, let range = connection.unreadableExclusion {
            try? OpenVPNChannel.leave(range: range, on: channel, until: .now + .seconds(5))
        }
        return end
    }
}

/// The frames between this program and the helper.
private enum HelperLine {
    static func read(from socket: Int32, budget: inout RunnerStreamBudget) throws -> TunnelRunnerCommand {
        let frame = try RunnerFrameIO.readFrame(from: socket, stream: .helperToTunnel, budget: &budget)
        var decoded: TunnelRunnerCommand?
        try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeTunnelCommand($0) }
        guard let command = decoded.take() else { throw RunnerProtocolError.invalidBody }
        return command
    }

    static func write(_ event: TunnelRunnerEvent, to socket: Int32) throws {
        try RunnerFrameIO.writeFrame(RunnerFrameCodec.encode(event), to: socket, stream: .tunnelToHelper)
    }

    static func write(_ note: OpenVPNNote, to socket: Int32) throws {
        guard let line = EngineDiagnosticLine(rawValue: note.rawValue) else { return }
        try write(.diagnostic(line), to: socket)
    }
}

/// Ends the connection when the helper or the app says so or is gone, at any
/// time: while the start is awaited, before the connection and during it.
final class Brake: @unchecked Sendable {
    private let lock = NSLock()
    private let channel: Int32
    private var isPulled = false
    private var isFault = false
    private var connection: OpenVPNConnection?

    private let watchers: DispatchGroup

    init(channel: Int32, watchers: DispatchGroup) {
        self.channel = channel
        self.watchers = watchers
    }

    var isOn: Bool { lock.withLock { isPulled } }

    /// Somebody said something that is not allowed.
    var wasFault: Bool { lock.withLock { isFault } }

    func pull(fault: Bool = false) {
        lock.withLock {
            if fault { isFault = true }
            guard !isPulled else { return }
            isPulled = true
            // Ends a wait for the start, and the app sees the end at once.
            OpenVPNChannel.hangUp(channel)
            connection?.stop()
        }
    }

    func attach(_ connection: OpenVPNConnection) {
        lock.withLock {
            self.connection = connection
            // It then opens no connection.
            if isPulled { connection.stop() }
        }
    }

    /// After the run: no stop may reach the connection from here on.
    func detach() { lock.withLock { connection = nil } }

    func watchHelper(on socket: Int32, budget: RunnerStreamBudget) {
        watch { [self] in
            var budget = budget
            do {
                let command = try HelperLine.read(from: socket, budget: &budget)
                switch consume command {
                case .stop: pull()
                case .openVPNStart: pull(fault: true)
                case .tunnelStart: pull(fault: true)
                case .reconnect: pull(fault: true)
                }
            } catch RunnerProtocolError.endOfStream { pull() } catch { pull(fault: true) }
        }
    }

    func watchApp() {
        watch { [self] in
            do throws(OpenVPNChannelError) {
                try OpenVPNChannel.waitForEnd(of: channel)
                pull()
            } catch { pull(fault: error == .malformed) }
        }
    }

    private func watch(_ body: @escaping @Sendable () -> Void) {
        watchers.enter()
        Thread.detachNewThread { [watchers] in
            body()
            watchers.leave()
        }
    }
}

/// Turns the connection's events into the helper's. Only the connection's
/// thread uses it.
final class Voice {
    private enum Phase { case comingUp, up, reconnecting }

    private let socket: Int32
    private let brake: Brake
    /// New settings without a reconnect of the library are told as a repair,
    /// the only way the helper takes them. It counts repairs and ends a
    /// connection that has too many, so only this many in a run are made up.
    static let maximumOfferRepairs = 4

    private var phase = Phase.comingUp
    private var metadata: EngineNetworkMetadata?
    /// What the helper has.
    private var told: EngineNetworkMetadata?
    private var offerRepairs = 0
    private var noted: Set<OpenVPNNote> = []

    var wasUp: Bool { phase != .comingUp }
    /// Something came back from the server, at any time in this run.
    private(set) var hadAnswer = false

    init(socket: Int32, brake: Brake) {
        self.socket = socket
        self.brake = brake
    }

    func say(_ event: OpenVPNConnectionEvent) {
        // Also while the run is being stopped: the app sends the sign-in to
        // another server only when this one never answered.
        if case .answered = event { hadAnswer = true }
        guard !brake.isOn else { return }
        // The helper is gone or does not read. Half a frame may be out, so
        // nothing may follow it.
        do { try tell(event) } catch { brake.pull(fault: true) }
    }

    private func tell(_ event: OpenVPNConnectionEvent) throws {
        switch event {
        case .waiting, .answered: break
        case .network(let report, let protection):
            metadata = report.metadata
            try noteWideRoute(report)
            if report.unreadableRoutes > 0 { try note(.unreadableRoute) }
            if report.otherOmissions > 0 { try note(.otherSettingsLeftOut) }
            if report.wantsBlocking { try note(.blockingLeftOut) }
            try describe(protection)
        case .offer(let report):
            metadata = report.metadata
            try noteWideRoute(report)
        case .protection(let protection): try describe(protection)
        case .connected:
            guard let metadata else { return }
            switch phase {
            case .comingUp:
                try HelperLine.write(.tlsConnected, to: socket)
                try HelperLine.write(.up(metadata), to: socket)
            case .reconnecting: try HelperLine.write(.metadata(metadata), to: socket)
            case .up:
                // A later message of the server brought another offer.
                guard metadata != told, offerRepairs < Self.maximumOfferRepairs else { return }
                offerRepairs += 1
                try HelperLine.write(.reconnecting, to: socket)
                try HelperLine.write(.metadata(metadata), to: socket)
            }
            told = metadata
            phase = .up
        case .reconnecting:
            // Several tries are one repair for the helper.
            guard phase == .up else { return }
            try HelperLine.write(.reconnecting, to: socket)
            phase = .reconnecting
        }
    }

    /// A line cannot be taken back: it says that such a route came at some time.
    private func noteWideRoute(_ report: OpenVPNNetworkReport) throws {
        guard report.hasWideRoute else { return }
        try note(.wideRoute)
        if report.hasOnlyOwnNetworks { try note(.noOtherRoute) }
    }

    private func describe(_ protection: OpenVPNProtection) throws {
        if protection.cipher.isCBC { try note(.oldCipher) }
        if protection.unpacksCompression { try note(.compression) }
    }

    /// Once for each connection. The helper keeps only the last lines, and one
    /// that is repeated at every reconnect would push out the others.
    private func note(_ note: OpenVPNNote) throws {
        guard noted.insert(note).inserted else { return }
        try HelperLine.write(note, to: socket)
    }
}

extension OpenVPNConnectionEnd {
    /// What the app must know about the whole run, because it may not have seen
    /// each step. It asks a question only at the start of a connection, and it
    /// goes to another server only when this one has got nothing.
    func inRun(hadAnswer: Bool, wasUp: Bool) -> OpenVPNConnectionEnd {
        switch self {
        case .challenge where wasUp: .signInNeeded
        case .unreachable where hadAnswer, .noAnswer where hadAnswer: .serverLost
        default: self
        }
    }

    /// The codes that all runners share. The note says more.
    var exitCode: TunnelExitCode {
        switch self {
        case .serverCertificate: .pinMismatch
        case .unreachable, .noAnswer, .serverLost: .gatewayUnreachable
        case .clientCertificate, .signInRejected, .signInNeeded, .challenge: .sessionRejected
        case .invalidNetworkSettings, .unreadableExclusion: .invalidMetadata
        case .settingsChanged: .ipChangedOnReconnect
        case .stopped, .invalidConfiguration, .keyPassphrase, .noCommonCipher, .compression, .serverTooOld, .endedByServer, .handshake, .other: .engineExited
        }
    }

    var note: OpenVPNNote? {
        switch self {
        case .stopped: nil
        case .invalidConfiguration: .invalidConfiguration
        case .unreachable: .unreachable
        case .noAnswer: .noAnswer
        case .serverLost: .serverLost
        case .serverCertificate: .serverCertificate
        case .clientCertificate: .clientCertificate
        case .signInRejected: .signInRejected
        case .signInNeeded: .signInNeeded
        case .keyPassphrase: .keyPassphrase
        case .challenge: .challenge
        case .noCommonCipher: .noCommonCipher
        case .compression: .serverCompression
        case .serverTooOld: .serverTooOld
        case .invalidNetworkSettings: .invalidNetworkSettings
        case .unreadableExclusion: .unreadableExclusion
        case .settingsChanged: .settingsChanged
        case .endedByServer: .endedByServer
        case .handshake: .handshake
        case .other: .other
        }
    }
}

extension OpenVPNStart {
    /// `address` is the helper's, never the app's. The message has one server.
    /// The message's own copies of the secrets are gone when it returns.
    init(_ message: consuming OpenVPNStartMessage, address: IPAddressLiteral) throws {
        let settings = message.record.settings, server = settings.servers[0]
        self.init(address: address, port: server.endpoint.port, transport: server.transport, trust: settings.trust)
        clientCertificate = settings.clientCertificate
        clientKey = try message.clientKey.copied()
        clientKeyPassphrase = try message.keyPassphrase.copied()
        if settings.asksForPassword { username = settings.username?.rawValue }
        password = try message.password.copied()
        code = try message.code.copied()
        question = try message.question.copied()
        // The library takes other texts for a cookie, too.
        if let cookie = try message.question.copied(), OpenVPNQuestion(cookie) == nil { throw OpenVPNConfigurationError.signIn }
        controlKeyKind = settings.controlKeyKind
        controlKey = try message.controlKey.copied()
        cipher = settings.cipher
        allowsCBC = settings.cbc != .never
        digest = settings.digest
        compression = settings.compression
        requiresTLS13 = settings.requiresTLS13
        timing = settings.timing
        tunnelMTU = settings.tunnelMTU
        mssfix = settings.mssfix
        routes = settings.routes
        excludedRoutes = settings.excludedRoutes
        dnsServers = settings.dnsServers
        dnsDomains = settings.dnsDomains
        forgetsPassword = settings.forgetsPassword
    }
}

private extension Optional where Wrapped == SecretBytes {
    /// Straight into memory that is wiped, like the original.
    borrowing func copied() throws -> SecretBytes? {
        switch self {
        case .none: return nil
        case .some(let secret):
            var copy = try SecretBytesBuilder(capacity: secret.count)
            try secret.withUnsafeBytes { try copy.append(contentsOf: $0) }
            return copy.finish()
        }
    }
}
