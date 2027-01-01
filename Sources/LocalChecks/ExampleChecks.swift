import VPNCore

/// What invented checks see, for example data. Nothing reaches a network.
public struct CheckExamples: Sendable {
    /// Every name has these addresses.
    public let addresses: [IPAddressLiteral]
    /// Connections to these ports are refused; all others are accepted.
    public let refusedPorts: Set<UInt16>

    public init(addresses: [IPAddressLiteral], refusedPorts: Set<UInt16>) {
        self.addresses = addresses
        self.refusedPorts = refusedPorts
    }
}

extension CheckRunner {
    /// A runner that answers from the examples alone, also for a VPN's checks:
    /// an invented tunnel can have the name of a real interface.
    public init(examples: CheckExamples) {
        self.init(examples: examples, clock: ContinuousClock())
    }

    init(examples: CheckExamples, clock: any Clock<Duration>) {
        let transport = ExampleTransport(examples: examples)
        self.init(transport: transport, tunnelSockets: { _ in transport }, clock: clock)
    }
}

private struct ExampleTransport: CheckTransport {
    let examples: CheckExamples

    /// Long enough to see that something runs. False if it was cancelled.
    private func pause() async -> Bool {
        (try? await Task.sleep(for: .milliseconds(400))) != nil
    }

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        guard await pause() else { return .interrupted }
        return examples.refusedPorts.contains(port) ? .refused : .connected
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation {
        _ = await pause()
        return examples.addresses.isEmpty ? .nameNotFound : .addresses(examples.addresses)
    }

    func ask(for site: WebsiteAddress, at address: IPAddressLiteral) async -> AttemptOutcome {
        guard await pause() else { return .interrupted }
        return examples.refusedPorts.contains(site.endpoint.port) ? .refused : .observed(.answered(status: 200, redirect: nil))
    }

    func lookUp(_ name: String) -> any HostLookup { ExampleLookup(addresses: examples.addresses) }
}

private struct ExampleLookup: HostLookup {
    let addresses: [IPAddressLiteral]
    private var result: LookupProgress { LookupProgress(addresses: addresses, state: .settled, nameNotFound: addresses.isEmpty) }
    func progress(beyond count: Int) async -> LookupProgress { result }
    func finish() async -> LookupProgress { result }
}
