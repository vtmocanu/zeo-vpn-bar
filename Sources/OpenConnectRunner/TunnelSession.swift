import COpenConnect
import Darwin
import EngineRunnerProtocol
import Foundation
import VPNCore

enum TunnelSession {
    static let reconnectIntervalSeconds = Int32(RECONNECT_INTERVAL_MIN)
    /// How long one reconnect may take, retries included, before the session
    /// is tried once more with the cookie it has, and how long that may take
    /// before it ends. The library's own bound is 60 s of pauses plus up to
    /// four 15 s connects; this one also covers a gateway that accepts and
    /// then stays silent.
    static let stallLimit = DispatchTimeInterval.seconds(120)
    /// GlobalProtect without ESP. When ESP does not come up, the library opens
    /// the HTTPS tunnel once with no retry, and one failure there ends the
    /// session; over TLS alone a broken stream takes the retrying reconnect.
    static let globalProtectTLSOnly = true
    static func run(
        _ start: borrowing TunnelStartCommand, descriptor: Int32,
        tunnelDescriptor: Int32, identityDescriptor: Int32, budget: RunnerStreamBudget,
        routeProbe: (VPNEndpoint) -> Bool, reconnectTimeout: Int32, reconnectInterval: Int32,
        globalProtectTLSOnly: Bool, stallLimit: DispatchTimeInterval, goodbyeLimit: DispatchTimeInterval,
        trace: @escaping @Sendable (String) -> Void
    ) throws -> TunnelExitCode {
        let control = try AuthControl(descriptor: descriptor, goodbyeLimit: goodbyeLimit, newConnectionIsRepair: start.engineProtocol == .anyConnect, trace: trace)
        let context = try TunnelLibraryContext(start, control: control, tunnelDescriptor: tunnelDescriptor)
        let watchdog = StallWatchdog(limit: stallLimit, rescue: { control.pause(if: $0) }, interrupt: { control.interrupt() },
                                     report: { [ending = context.ending] in
            // No look at the route here, as in a normal end: it could block.
            control.sendLast { control.hasViolation ? nil : ending.claimReason() }
        }, abandon: { _exit(70) })
        let tlsOnly = start.engineProtocol == .globalProtect && globalProtectTLSOnly
        // Not for GlobalProtect with ESP: its periodic HIP check opens HTTPS
        // sessions that no confirmed reconnect follows.
        if tlsOnly || start.engineProtocol == .anyConnect { context.watchdog = watchdog }
        // Last of the deferred steps: a teardown that hangs is abandoned too.
        defer { watchdog.finish() }
        control.start(budget: budget)
        defer { control.finish() }
        guard fcntl(tunnelDescriptor, F_GETFD) >= 0 else { return .engineExited }
        var callbacks: UnsafeMutableRawPointer?
        var pipe: Int32 = -1
        let opaque = Unmanaged.passUnretained(context).toOpaque()
        guard let vpn = copenconnect_new("ZeoVPNBar", validatePin, rejectForm, progressClass, opaque, &callbacks, &pipe) else { return .engineExited }
        context.vpn = vpn
        defer {
            control.detachCommandPipe()
            openconnect_clear_cookie(vpn)
            copenconnect_free(vpn, callbacks)
            context.vpn = nil
        }
        openconnect_set_system_trust(vpn, 0)
        openconnect_set_loglevel(vpn, PRG_DEBUG)
        openconnect_set_protect_socket_handler(vpn, prepareSocket)
        let protocolName = start.engineProtocol == .anyConnect ? "anyconnect" : "gp"
        guard protocolName.withCString({ openconnect_set_protocol(vpn, $0) }) == 0,
              start.connectURL.rawValue.withCString({ openconnect_parse_url(vpn, $0) }) == 0
        else { return .engineExited }
        if tlsOnly {
            guard openconnect_disable_dtls(vpn) == 0 else { return .engineExited }
        }
        openconnect_override_getaddrinfo(vpn, pinnedAddress)
        guard context.cookie.bytes.withCStringBytes({ openconnect_set_cookie(vpn, $0) }) == 0 else { return .engineExited }
        if start.hasClientIdentity {
            guard fcntl(identityDescriptor, F_GETFD) >= 0, let passphrase = context.passphrase else { return .identityFileFailed }
            let path = "/dev/fd/\(identityDescriptor)"
            guard path.withCString({ openconnect_set_client_cert(vpn, $0, $0) }) == 0,
                  passphrase.bytes.withCStringBytes({ openconnect_set_key_password(vpn, $0) }) == 0
            else { return .identityFileFailed }
        }
        guard pipe >= 0 else { return .engineExited }
        control.attachCommandPipe(pipe)
        openconnect_set_setup_tun_handler(vpn, setupTunnel)
        openconnect_set_reconnected_handler(vpn, reconnected)
        if control.isCancelled { return .engineExited }
        trace("tunnel.connect.enter")
        let connected = openconnect_make_cstp_connection(vpn)
        trace("tunnel.connect.return=\(connected)")
        if control.protocolViolated { throw RunnerProtocolError.invalidBody }
        if control.isCancelled { return context.failure ?? .engineExited }
        if let failure = context.failure { return failure }
        // GP returns permission errors for rejected config/tunnel cookies;
        // pin and address-change callbacks above retain their specific reason.
        if connected == -EPERM || connected == -EACCES { return .sessionRejected }
        guard connected == 0 else {
            if context.transportFailure {
                let endpoint = try VPNEndpoint(host: start.gatewayAddress.rawValue, port: Int(start.connectURL.port))
                return routeProbe(endpoint) ? .gatewayRouteUnusable : .gatewayUnreachable
            }
            return .engineExited
        }
        try control.send(.tlsConnected)
        context.transportFailure = false
        // No external scripts. A server with no DTLS configuration falls back
        // to TCP; the library then invokes setupTunnel with its final MTU.
        _ = openconnect_setup_dtls(vpn, 10)
        trace("tunnel.mainloop.enter")
        var result = context.ending.loop { openconnect_mainloop(vpn, reconnectTimeout, reconnectInterval) }
        trace("tunnel.mainloop.return=\(result)")
        // The loop returns zero after a pause, with its connections closed,
        // and then starts with a reconnect. Each pause that the watchdog wrote
        // or the helper asked for allows that once.
        while result == 0, context.failure == nil, !watchdog.expired, let pause = control.takePause() {
            context.resume(after: pause)
            result = context.ending.loop { openconnect_mainloop(vpn, reconnectTimeout, reconnectInterval) }
            trace("tunnel.mainloop.return=\(result)")
        }
        if control.protocolViolated { throw RunnerProtocolError.invalidBody }
        if watchdog.expired {
            if let failure = context.failure { return failure }
            guard context.transportFailure else { return .gatewayUnreachable }
            let endpoint = try VPNEndpoint(host: start.gatewayAddress.rawValue, port: Int(start.connectURL.port))
            return routeProbe(endpoint) ? .gatewayRouteUnusable : .gatewayUnreachable
        }
        if context.failure == nil, !control.isCancelled, result < 0, context.transportFailure {
            let endpoint = try VPNEndpoint(host: start.gatewayAddress.rawValue, port: Int(start.connectURL.port))
            return routeProbe(endpoint) ? .gatewayRouteUnusable : .gatewayUnreachable
        }
        return context.failure ?? .engineExited
    }

    private static func context(_ opaque: UnsafeMutableRawPointer?) -> TunnelLibraryContext? {
        guard let original = copenconnect_callback_context(opaque) else { return nil }
        return Unmanaged<TunnelLibraryContext>.fromOpaque(original).takeUnretainedValue()
    }

    private static let validatePin: openconnect_validate_peer_cert_vfn = { opaque, _ in
        guard let context = context(opaque), let vpn = context.vpn,
              let checked = ServerPin(rawValue: context.pin.rawValue)
        else { return -1 }
        if checked.rawValue.withCString({ openconnect_check_peer_cert_hash(vpn, $0) }) == 0 { return 0 }
        context.fail(.pinMismatch)
        return -1
    }

    private static let rejectForm: openconnect_process_auth_form_vfn = { opaque, _ in
        if let context = context(opaque), !context.control.hasBegunGoodbye { context.failure = .sessionRejected }
        return OC_FORM_RESULT_ERR
    }

    private static let prepareSocket: openconnect_protect_socket_vfn = { opaque, descriptor in
        context(opaque)?.control.captureInterruptSocket(descriptor)
    }

    private static let pinnedAddress: openconnect_getaddrinfo_vfn = { opaque, _, service, hints, result in
        guard let context = context(opaque) else { return EAI_FAIL }
        var numeric = hints?.pointee ?? addrinfo()
        numeric.ai_flags |= AI_NUMERICHOST
        return context.gateway.rawValue.withCString { getaddrinfo($0, service, &numeric, result) }
    }

    private static let setupTunnel: openconnect_setup_tun_vfn = { opaque in
        guard let context = context(opaque), let vpn = context.vpn else { return }
        guard openconnect_setup_tun_fd(vpn, context.tunnelDescriptor) == 0 else {
            context.fail(.engineExited)
            return
        }
        guard !context.control.isCancelled else { return }
        do {
            let metadata = try context.metadata()
            context.control.setStanding(true)
            try context.control.send(.up(metadata))
            context.applied = metadata
        } catch { context.fail(.invalidMetadata) }
    }

    private static let reconnected: openconnect_reconnected_vfn = { opaque in
        guard let context = context(opaque), !context.control.isCancelled else { return }
        do {
            let metadata = try context.metadata()
            guard metadata.ipv4?.address == context.applied?.ipv4?.address,
                  metadata.ipv6?.address == context.applied?.ipv6?.address else {
                context.fail(.ipChangedOnReconnect)
                return
            }
            try context.beginReconnect()
            context.control.setStanding(true)
            try context.control.send(.metadata(metadata))
            context.applied = metadata
            context.reconnecting = false
            context.transportFailure = false
            context.watchdog?.disarm()
        } catch { context.fail(.invalidMetadata) }
    }

    private static let progressClass: copenconnect_progress_class_vfn = { opaque, code in
        guard let context = context(opaque) else { return }
        // Before the look at the cancel, which a stop can overtake.
        if code == Int32(COPENCONNECT_RECONNECT_DUE.rawValue) { context.control.repairBegins() }
        guard !context.control.isCancelled else { return }
        context.progress(code)
    }
}

final class TunnelLibraryContext {
    let control: AuthControl
    let cookie: RunnerSecretCell
    let passphrase: RunnerSecretCell?
    let pin: ServerPin
    let gateway: IPAddressLiteral
    let engineProtocol: OpenConnectProtocol
    let tunnelDescriptor: Int32
    var vpn: OpaquePointer?
    let ending = TunnelEnding()
    var failure: TunnelExitCode? {
        get { ending.failure }
        set { ending.failure = newValue }
    }
    var transportFailure = false
    var applied: EngineNetworkMetadata?
    var reconnecting = false
    /// Not set for GlobalProtect with ESP.
    var watchdog: StallWatchdog?
    private var reconnectTimes: [ContinuousClock.Instant] = []

    init(_ start: borrowing TunnelStartCommand, control: AuthControl, tunnelDescriptor: Int32) throws {
        self.control = control
        self.tunnelDescriptor = tunnelDescriptor
        pin = start.serverPin
        gateway = start.gatewayAddress
        engineProtocol = start.engineProtocol
        cookie = try start.withCookieBytes { try RunnerSecretCell(copying: $0) }
        passphrase = try start.withCertificatePassphraseBytes { try RunnerSecretCell(copying: $0) }
    }

    func fail(_ code: TunnelExitCode) {
        if !control.hasBegunGoodbye { failure = code }
        control.interrupt()
    }

    func progress(_ code: Int32) {
        control.recordTrace("tunnel.progress.class=\(code)")
        switch code {
        case Int32(COPENCONNECT_CONNECT_FAILED.rawValue), Int32(COPENCONNECT_TLS_FAILED.rawValue): transportFailure = true
        case Int32(COPENCONNECT_IP_CHANGED.rawValue): failure = .ipChangedOnReconnect
        case Int32(COPENCONNECT_SESSION_REJECTED.rawValue):
            if failure == nil { failure = .sessionRejected }
        case Int32(COPENCONNECT_RECONNECTING.rawValue): reconnectStarted()
        case Int32(COPENCONNECT_RECONNECT_DUE.rawValue):
            // For AnyConnect a read error can be the DTLS session's, which
            // starts no HTTPS reconnect; its TLS negotiation says so instead.
            guard watchdog != nil, engineProtocol == .globalProtect else { return }
            reconnectStarted()
        case Int32(COPENCONNECT_TLS_NEGOTIATION.rawValue):
            // After up, AnyConnect opens a new HTTPS session only to reconnect.
            // GlobalProtect also opens one for its periodic HIP check, which
            // is not a reconnect, so a stalled first-try GlobalProtect
            // reconnect still shows as connected.
            if engineProtocol == .anyConnect { reconnectStarted() }
        default: break
        }
        control.diagnostic(code)
    }

    private func reconnectStarted() {
        guard applied != nil else { return }
        // Armed once per reconnect: a retry never extends the limit.
        watchdog?.arm()
        do { try beginReconnect() } catch { control.abortProtocol() }
    }

    /// The next loop starts with a reconnect that no message announces. One
    /// that the helper asked for is new and has its own rescue; after a stall
    /// the pause was the rescue.
    func resume(after pause: AuthControl.Pause) {
        switch pause {
        case .requested: watchdog?.arm()
        case .stalled: watchdog?.armAfterRescue()
        }
        do {
            if case .requested(let deadline) = pause { try control.send(.requestedReconnect(deadline: deadline)) }
            try beginReconnect()
        } catch { control.abortProtocol() }
    }

    func metadata() throws -> EngineNetworkMetadata {
        guard let vpn else { throw RunnerProtocolError.invalidBody }
        var info: UnsafePointer<oc_ip_info>?
        var options: UnsafePointer<oc_vpn_option>?
        guard openconnect_get_ip_info(vpn, &info, &options, nil) == 0, let info else { throw RunnerProtocolError.invalidBody }
        return try NetworkMetadataMapper.copy(info.pointee, gateway: gateway, options: options, engineProtocol: engineProtocol)
    }

    func beginReconnect(now: ContinuousClock.Instant = .now) throws {
        if reconnecting || control.isCancelled { return }
        reconnectTimes.removeAll { $0.duration(to: now) >= .seconds(EngineRunnerProtocolContract.reconnectWindowSeconds) }
        guard reconnectTimes.count < EngineRunnerProtocolContract.maximumReconnectCyclesPerWindow else {
            control.abortProtocol()
            throw RunnerProtocolError.limitExceeded
        }
        reconnectTimes.append(now)
        reconnecting = true
        control.setStanding(false)
        try control.send(.reconnecting)
    }
}
