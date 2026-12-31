import VPNCore

/// One run of one check under one deadline.
enum CheckRun {
    /// What the work can say, and until when.
    private enum Finding: Sendable {
        /// Holds only if it was made before the deadline.
        case decided(CheckObservation)
        /// What was already known when the deadline came.
        case cutOff(CheckObservation)
        /// Nothing could be sent through the tunnel.
        case skipped(CheckSkip)
    }

    enum End: Equatable, Sendable {
        case result(CheckResult)
        case skipped(CheckSkip)
    }

    private enum Seen: Sendable {
        case observation(CheckObservation)
        case skipped(CheckSkip)
    }

    /// A check of this Mac.
    static func result(of check: CheckDefinition, transport: any CheckTransport, clock: some Clock<Duration>) async -> CheckResult {
        let (seen, elapsed) = await run(check, clock) { await observe(check, transport, $0) }
        // Only a VPN's check is skipped.
        guard case .observation(let observation) = seen else { return result(of: check, .notSent, elapsed) }
        return result(of: check, observation, elapsed)
    }

    /// A VPN's check, over sockets that use nothing but its tunnel. An address
    /// that is left out of the VPN gets no socket.
    static func end(
        of check: CheckDefinition, sockets: any CheckSockets, clock: some Clock<Duration>,
        isLeftOut: @escaping @Sendable (IPAddressLiteral) -> Bool = { _ in false }
    ) async -> End {
        let (seen, elapsed) = await run(check, clock) { await observe(check, throughTunnel: sockets, isLeftOut, $0) }
        switch seen {
        case .observation(let observation): return .result(result(of: check, observation, elapsed))
        case .skipped(let reason): return .skipped(reason)
        }
    }

    private static func result(of check: CheckDefinition, _ observation: CheckObservation, _ elapsed: Duration) -> CheckResult {
        CheckResult(
            id: check.id, revision: check.revision, observation: observation, verdict: check.verdict(for: observation), elapsed: elapsed
        )
    }

    private static func run(
        _ check: CheckDefinition, _ clock: some Clock<Duration>, _ work: @escaping @Sendable (@Sendable () -> Bool) async -> Finding
    ) async -> (Seen, Duration) {
        // Fixed before anything starts, so no delay in starting moves it.
        let start = clock.now
        let deadline = start.advanced(by: .seconds(check.timeout.rawValue))
        let isOver: @Sendable () -> Bool = { clock.now >= deadline }
        let seen = await withTaskGroup(of: Seen?.self) { group in
            group.addTask {
                switch await work(isOver) {
                case .cutOff(let observation): return .observation(observation)
                // The transport can answer late, also with a success.
                case .decided(let observation): return .observation(isOver() ? .timedOut : observation)
                case .skipped(let reason): return .skipped(reason)
                }
            }
            group.addTask {
                try? await clock.sleep(until: deadline, tolerance: nil)
                return nil
            }
            let first = await group.next() ?? nil
            group.cancelAll()
            if let first { return first }
            // The work returns once its sockets are closed.
            return (await group.next() ?? nil) ?? .observation(.timedOut)
        }
        return (seen, start.duration(to: clock.now))
    }

    private static func observe(_ check: CheckDefinition, _ transport: any CheckTransport, _ isOver: @Sendable () -> Bool) async -> Finding {
        // The timer cancels a little after the deadline, so everything that
        // starts network work looks at the clock itself.
        guard !isOver() else { return .cutOff(.timedOut) }
        switch check.kind {
        case .tcpConnect(let endpoint, _):
            return .decided(await tryAddresses(ofHost: endpoint.host, transport, isOver) { address in
                switch await transport.connect(to: address, port: endpoint.port) {
                case .connected: .observed(.connected(address))
                case .refused: .refused
                case .failed, .notSent: .failed
                case .interrupted: .interrupted
                }
            })
        case .website(let site, _):
            return .decided(await tryAddresses(ofHost: site.endpoint.host, transport, isOver) { await transport.ask(for: site, at: $0) })
        case .resolverQuery(let resolver, let name, _):
            let question = DNSQuestion(name: name, type: check.askedFamily == .ipv6 ? .aaaa : .a)
            let observation = await transport.query(question, resolver: resolver)
            // Also true, and more exact, after the deadline.
            return observation == .noMatchingReply ? .cutOff(observation) : .decided(observation)
        case .systemLookup(let name, _):
            return await lookUp(name.rawValue, for: check, transport, isOver)
        case .resolvedConnect:
            // The definition allows it for a VPN only.
            return .cutOff(.notSent)
        }
    }

    // MARK: Through a tunnel

    private static func observe(
        _ check: CheckDefinition, throughTunnel sockets: any CheckSockets, _ isLeftOut: @Sendable (IPAddressLiteral) -> Bool,
        _ isOver: @Sendable () -> Bool
    ) async -> Finding {
        guard !isOver() else { return .cutOff(.timedOut) }
        switch check.kind {
        case .tcpConnect(let endpoint, _):
            // The definition allows no name here.
            guard let address = IPAddressLiteral(rawValue: endpoint.host) else { return .skipped(.noRoute) }
            guard address.family == .ipv4 else { return .skipped(.ipv6) }
            return await connect(toAny: [address], port: endpoint.port, in: check.scope, sockets, isLeftOut, isOver)
        case .resolverQuery(let resolver, let name, _):
            return await ask(resolver, for: name, check, sockets, isLeftOut)
        case .resolvedConnect(let endpoint, let resolver, _):
            guard let name = DNSDomain(rawValue: endpoint.host) else { return .skipped(.noRoute) }
            let answer = await ask(resolver, for: name, check, sockets, isLeftOut)
            guard case .decided(.addresses(let addresses)) = answer else { return answer }
            return await connect(toAny: addresses, port: endpoint.port, in: check.scope, sockets, isLeftOut, isOver)
        case .systemLookup, .website:
            // The definition allows them for this Mac only.
            return .skipped(.noRoute)
        }
    }

    /// Only the resolver's address counts here: what it answers is true whatever
    /// way leads to the addresses in the answer. ``connect`` looks at those.
    private static func ask(
        _ resolver: IPAddressLiteral, for name: DNSDomain, _ check: CheckDefinition, _ sockets: any CheckSockets,
        _ isLeftOut: @Sendable (IPAddressLiteral) -> Bool
    ) async -> Finding {
        guard resolver.family == .ipv4 else { return .skipped(.ipv6) }
        guard !isLeftOut(resolver) else { return .skipped(.localNetwork) }
        let question = DNSQuestion(name: name, type: check.askedFamily == .ipv6 ? .aaaa : .a)
        let observation = await sockets.query(question, resolver: resolver)
        switch observation {
        case .notSent: return .skipped(.noRoute)
        case .noMatchingReply: return .cutOff(observation)
        default: return .decided(observation)
        }
    }

    /// One after the other. An address that the tunnel does not take was not
    /// tried, so only what the others said is left, and "refused" needs all.
    /// If one of them is left out of the VPN, none is tried: which one another
    /// program would use is not known.
    private static func connect(
        toAny addresses: [IPAddressLiteral], port: UInt16, in scope: CheckDefinition.Scope, _ sockets: any CheckSockets,
        _ isLeftOut: @Sendable (IPAddressLiteral) -> Bool, _ isOver: @Sendable () -> Bool
    ) async -> Finding {
        guard !addresses.contains(where: isLeftOut) else { return .skipped(.localNetwork) }
        var (refused, failed, notSent) = (0, 0, 0)
        for address in addresses.prefix(CheckRunner.maximumCandidates) {
            // An answer can hold an address the form would refuse.
            guard CheckDestination.isAllowed(address, in: scope) else { continue }
            guard !isOver() else { return .cutOff(.timedOut) }
            switch await sockets.connect(to: address, port: port) {
            case .connected: return .decided(.connected(address))
            case .refused: refused += 1
            case .failed: failed += 1
            case .notSent: notSent += 1
            case .interrupted: return .decided(.timedOut)
            }
        }
        if notSent == addresses.count { return .skipped(.noRoute) }
        guard refused + failed == addresses.count else { return .decided(.incomplete) }
        return .decided(failed == 0 ? .refused(candidates: refused) : .notConnected)
    }

    /// Tries the one address that was typed, or a name's addresses in the order
    /// they arrive, while the lookup goes on. "Refused" needs every address of a
    /// settled lookup to have refused.
    private static func tryAddresses(
        ofHost host: String, _ transport: any CheckTransport, _ isOver: @Sendable () -> Bool,
        _ attempt: (IPAddressLiteral) async -> AttemptOutcome
    ) async -> CheckObservation {
        if let address = IPAddressLiteral(rawValue: host) {
            switch await attempt(address) {
            case .observed(let observation): return observation
            case .refused: return .refused(candidates: 1)
            case .failed: return .notConnected
            case .interrupted: return .timedOut
            }
        }
        let lookup = transport.lookUp(host)
        var progress = LookupProgress()
        var isFinal = false
        var tried = 0
        var refused = 0
        var hasSkipped = false
        while true {
            if tried < progress.addresses.count {
                guard tried < CheckRunner.maximumCandidates else {
                    _ = await lookup.finish()
                    return .incomplete
                }
                let address = progress.addresses[tried]
                tried += 1
                // A name can lead to an address the form would refuse.
                guard CheckDestination.isAllowed(address) else {
                    hasSkipped = true
                    continue
                }
                guard !isOver() else {
                    _ = await lookup.finish()
                    return .timedOut
                }
                switch await attempt(address) {
                case .observed(let observation):
                    _ = await lookup.finish()
                    return observation
                case .refused:
                    refused += 1
                case .failed:
                    break
                case .interrupted:
                    _ = await lookup.finish()
                    return .timedOut
                }
            } else if isFinal {
                break
            } else {
                progress = await lookup.progress(beyond: tried)
                if Task.isCancelled {
                    _ = await lookup.finish()
                    return .timedOut
                }
                // Nothing new although it returned, so the lookup is not open
                // any more. The final list can still hold one last address.
                if progress.addresses.count <= tried {
                    progress = await lookup.finish()
                    isFinal = true
                }
            }
        }
        if progress.addresses.isEmpty { return empty(progress) }
        guard progress.state == .settled, !hasSkipped else { return .incomplete }
        return refused == tried ? .refused(candidates: refused) : .notConnected
    }

    private static func lookUp(
        _ name: String, for check: CheckDefinition, _ transport: any CheckTransport, _ isOver: @Sendable () -> Bool
    ) async -> Finding {
        let lookup = transport.lookUp(name)
        // Only what was here before the deadline counts.
        var known = LookupProgress()
        while known.state == .open {
            let next = await lookup.progress(beyond: known.addresses.count)
            if isOver() || Task.isCancelled { break }
            known = next
        }
        // An address can have arrived since the last look.
        let last = await lookup.finish()
        if !isOver(), !Task.isCancelled { known = last }
        let found = CheckObservation.addresses(known.addresses)
        // An address that meets the expectation does so whatever is missing.
        let isMet = !known.addresses.isEmpty && check.verdict(for: found) == .pass
        switch known.state {
        case .open: return .cutOff(isMet ? found : .timedOut)
        case .settled: return .cutOff(known.addresses.isEmpty ? empty(known) : found)
        case .failed: return .cutOff(isMet ? found : known.addresses.isEmpty ? .lookupFailed : .incomplete)
        }
    }

    private static func empty(_ progress: LookupProgress) -> CheckObservation {
        guard progress.state == .settled else { return .lookupFailed }
        return progress.nameNotFound ? .nameNotFound : .noAddress
    }
}
