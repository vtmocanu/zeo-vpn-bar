import PrivilegedIPC
import VPNCore
import VPNRuntime

/// What an example VPN does when it connects.
struct DemoScript: Sendable {
    enum Course: Sendable {
        case connects
        /// Asks this first; any answer is right.
        case asks(GatewayAuthForm)
        case fails(EngineFailureReason)
    }

    var course: Course
    let interface: TunnelInterfaceName
    let metadata: EngineNetworkMetadata
    /// Its names are looked up at its own DNS server, as after an approval.
    var usesDNS = false
}

/// Plays the scripts. It starts no process and opens no connection.
struct DemoEngine: EngineAdapter {
    static let loginPassword = CredentialSlotID(rawValue: "login-password")!
    static let certificatePassphrase = CredentialSlotID(rawValue: "certificate-passphrase")!

    let backend = VPNBackend.openConnect
    let scripts: [ProfileID: DemoScript]
    /// For a VPN that was added to the examples.
    let other: DemoScript
    var pause: Duration = .milliseconds(700)

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        guard case .openConnect(let settings)? = profile.backendExtension else { return [] }
        var slots = [try? CredentialSlotDescriptor(id: Self.loginPassword, kind: .password, persistencePolicy: .allowed, label: "Login password")]
        if settings.clientIdentityID != nil {
            slots.append(try? CredentialSlotDescriptor(id: Self.certificatePassphrase, kind: .passphrase, persistencePolicy: .allowed,
                                                       label: "Certificate passphrase"))
        }
        return slots.compactMap(\.self)
    }

    func readiness(for profile: VPNProfile) -> EngineProfileReadiness { profile.backendExtension == nil ? .incomplete : .ready }

    /// An example whose key changed connects once the shown key is trusted.
    private func script(for profile: VPNProfile) -> DemoScript {
        var script = scripts[profile.id] ?? other
        if case .fails(.pinMismatch) = script.course, case .openConnect(let settings)? = profile.backendExtension,
           let pin = DemoServerKey.pin, settings.serverPins.contains(pin) {
            script.course = .connects
        }
        return script
    }

    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        DemoSession(attemptID: attemptID, script: script(for: profile), leftOut: profile.networkPolicyExtension?.excludedRoutes ?? [],
                    added: profile.networkPolicyExtension?.includedRoutes ?? [],
                    names: profile.networkPolicyExtension?.extraDomains ?? [],
                    servers: profile.networkPolicyExtension?.dnsServers ?? [],
                    usesRoutes: profile.networkPolicyExtension?.usesGatewayRoutes ?? true,
                    usesNames: profile.networkPolicyExtension?.usesGatewayNames ?? true, pause: pause)
    }
}

private actor DemoSession: EngineSession {
    nonisolated let events: AsyncStream<EngineEvent>
    private let continuation: AsyncStream<EngineEvent>.Continuation
    private let attemptID: AttemptID
    private let script: DemoScript
    /// The routes that the user switched off in the example.
    private let leftOut: [IPPrefix]
    private let added: [IPPrefix]
    private let names: [DNSDomain]
    private let servers: [IPAddressLiteral]
    private let usesRoutes: Bool
    private let usesNames: Bool
    private let pause: Duration
    private var openPrompt: ChallengePromptID?
    private var work: Task<Void, Never>?
    private var isStopped = false

    init(attemptID: AttemptID, script: DemoScript, leftOut: [IPPrefix], added: [IPPrefix], names: [DNSDomain], servers: [IPAddressLiteral],
         usesRoutes: Bool, usesNames: Bool, pause: Duration) {
        self.attemptID = attemptID
        self.script = script
        self.leftOut = leftOut
        self.added = added
        self.names = names
        self.servers = servers
        self.usesRoutes = usesRoutes
        self.usesNames = usesNames
        self.pause = pause
        (events, continuation) = AsyncStream.makeStream()
    }

    func start(credentials: borrowing AttemptCredentials) async {
        switch script.course {
        case .connects:
            connect()
        case .fails(let reason):
            later { $0.emit(.failed(reason)) }
        case .asks(let form):
            later {
                $0.openPrompt = form.promptID
                $0.emit(.authenticationChallenge(form))
            }
        }
    }

    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        let answered = response.promptID
        _ = consume response
        guard let prompt = openPrompt, prompt == answered else { return .stalePrompt }
        openPrompt = nil
        connect()
        return .accepted
    }

    func cancelChallenge(promptID: ChallengePromptID) async {
        if openPrompt == promptID { openPrompt = nil }
    }

    func stop() async {
        isStopped = true
        work?.cancel()
        await work?.value
        continuation.finish()
    }

    private func connect() {
        later {
            $0.emit(.authenticated)
            $0.emit(.metadataReceived($0.script.metadata))
            #if ZEOVPN_ROUTE_SLICE
            if let report = $0.script.report(leavingOut: $0.leftOut, adding: $0.added, names: $0.names, servers: $0.servers,
                                                 usesRoutes: $0.usesRoutes, usesNames: $0.usesNames) { $0.emit(.networkReported(report)) }
            #endif
            $0.emit(.tunnelUp(interfaceName: $0.script.interface))
        }
    }

    private func later(_ action: @escaping @Sendable (isolated DemoSession) -> Void) {
        guard !isStopped else { return }
        work = Task { [pause] in
            guard (try? await Task.sleep(for: pause)) != nil, !isStopped else { return }
            action(self)
        }
    }

    private func emit(_ kind: EngineEventKind) { continuation.yield(EngineEvent(attemptID: attemptID, kind: kind)) }
}

#if ZEOVPN_ROUTE_SLICE
extension DemoScript {
    /// The example's own routes and the added ones, without those that are off. An example reports no
    /// route inside another, so each is off as a whole or not at all. Its DNS is
    /// used only while a route leads to every DNS server.
    func report(leavingOut leftOut: [IPPrefix], adding added: [IPPrefix] = [], names: [DNSDomain] = [], servers own: [IPAddressLiteral] = [],
                usesRoutes: Bool = true, usesNames: Bool = true) -> EngineNetworkReport? {
        let pushedRoutes = usesRoutes ? metadata.ipv4SplitInclude : []
        let installed = (pushedRoutes + added.filter { !pushedRoutes.contains($0) }).filter { route in !leftOut.contains { $0.contains(route) } }
        let servers = own.isEmpty ? metadata.dnsServers : own
        let reachesDNS = servers.allSatisfy { server in installed.contains { $0.contains(server) } }
        let pushed = usesNames ? metadata.splitDNSDomains.first ?? metadata.defaultDomain : nil
        let count = (pushed == nil ? 0 : 1) + names.count { $0 != pushed }
        let plan = usesDNS && reachesDNS && count > 0 ? try? EngineNetworkReport.DNSPlan(
            servers: servers, matchDomainCount: count, firstMatchDomain: pushed ?? names.first, skippedServers: []) : nil
        return try? EngineNetworkReport(
            installedRouteCount: installed.count, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 0,
            skipped: [], skippedOverflow: 0, dnsServersNotApplied: plan == nil ? servers.count : 0,
            dnsDomainsNotApplied: usesDNS && plan == nil ? count : 0, failure: nil,
            dns: plan == nil ? nil : .configured, dnsPlan: plan, leftOutRoutes: leftOut, addedRoutes: added, addedDomains: names, ownDNSServers: own,
            usesGatewayNames: usesNames, usesGatewayRoutes: usesRoutes
        )
    }
}
#endif
