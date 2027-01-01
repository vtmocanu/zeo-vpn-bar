import VPNCore

/// One run of one check under one deadline.
enum CheckRun {
    /// What the work can say, and until when.
    private enum Finding: Sendable {
        /// Holds only if it was made before the deadline.
        case decided(CheckObservation)
        /// What was known before the deadline, or is true after it too.
        case cutOff(CheckObservation)
        /// Nothing could be sent through the tunnel.
        case skipped(CheckSkip)
    }

    enum End: Equatable, Sendable {
        case result(CheckResult)
        case skipped(CheckSkip)
    }

    /// Which way other programs' traffic to an address would take now.
    enum Way: Equatable, Sendable {
        case tunnel
        case none
        /// The tunnel of this other VPN, or an unknown way.
        case elsewhere(ProfileID?)
        case unknown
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
    /// that is left out of the VPN, or that other programs would reach another
    /// way, gets no socket.
    static func end(
        of check: CheckDefinition, sockets: any CheckSockets, clock: some Clock<Duration>,
        isLeftOut: @escaping @Sendable (IPAddressLiteral) -> Bool = { _ in false },
        way: @escaping @Sendable (IPAddressLiteral) async -> Way = { _ in .tunnel }
    ) async -> End {
        let tunnel = Tunnel(sockets: sockets, isLeftOut: isLeftOut, way: way)
        let (seen, elapsed) = await run(check, clock) { await observe(check, through: tunnel, $0) }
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

    /// What a VPN's check goes by.
    private struct Tunnel: Sendable {
        let sockets: any CheckSockets
        let isLeftOut: @Sendable (IPAddressLiteral) -> Bool
        let way: @Sendable (IPAddressLiteral) async -> Way

        /// Why nothing may be said about this address now.
        func skip(_ address: IPAddressLiteral) async -> CheckSkip? {
            switch await way(address) {
            case .tunnel: nil
            case .none: .noRoute
            case .elsewhere(let other): .routedElsewhere(other)
            case .unknown: .routeUnknown
            }
        }
    }

    private static func observe(_ check: CheckDefinition, through tunnel: Tunnel, _ isOver: @Sendable () -> Bool) async -> Finding {
        guard !isOver() else { return .cutOff(.timedOut) }
        switch check.kind {
        case .tcpConnect(let endpoint, _):
            // The definition allows no name here.
            guard let address = IPAddressLiteral(rawValue: endpoint.host) else { return .skipped(.noRoute) }
            guard address.family == .ipv4 else { return .skipped(.ipv6) }
            return await connect(toAny: [address], port: endpoint.port, in: check.scope, tunnel, isOver)
        case .resolverQuery(let resolver, let name, _):
            return await ask(resolver, for: name, check, tunnel, isOver)
        case .resolvedConnect(let endpoint, let resolver, _):
            guard let name = DNSDomain(rawValue: endpoint.host) else { return .skipped(.noRoute) }
            let answer = await ask(resolver, for: name, check, tunnel, isOver)
            guard case .cutOff(.addresses(let addresses)) = answer else { return answer }
            return await connect(toAny: addresses, port: endpoint.port, in: check.scope, tunnel, isOver)
        case .systemLookup, .website:
            // The definition allows them for this Mac only.
            return .skipped(.noRoute)
        }
    }

    /// Only the resolver's address counts here: what it answers is true whatever
    /// way leads to the addresses in the answer. ``connect`` looks at those.
    ///
    /// The way is asked for before the question and again after the answer, and
    /// what was seen is dropped when it has changed. An answer counts if it came
    /// before the deadline, however long the second look then takes.
    private static func ask(
        _ resolver: IPAddressLiteral, for name: DNSDomain, _ check: CheckDefinition, _ tunnel: Tunnel, _ isOver: @Sendable () -> Bool
    ) async -> Finding {
        guard resolver.family == .ipv4 else { return .skipped(.ipv6) }
        guard !tunnel.isLeftOut(resolver) else { return .skipped(.localNetwork) }
        let question = DNSQuestion(name: name, type: check.askedFamily == .ipv6 ? .aaaa : .a)
        if let reason = await tunnel.skip(resolver) { return .skipped(reason) }
        guard !isOver() else { return .cutOff(.timedOut) }
        let observation = await tunnel.sockets.query(question, resolver: resolver)
        let isLate = isOver()
        if let reason = await tunnel.skip(resolver) { return .skipped(reason) }
        switch observation {
        case .notSent: return .skipped(.noRoute)
        case .noMatchingReply: return .cutOff(observation)
        default: return .cutOff(isLate ? .timedOut : observation)
        }
    }

    /// One after the other. An address that the tunnel does not take was not
    /// tried, so only what the others said is left, and "refused" needs all.
    /// If one of them is left out of the VPN, or has another way, none is tried:
    /// which one another program would use is not known. For the same reason all
    /// of them are looked at once more before anything is said.
    private static func connect(
        toAny addresses: [IPAddressLiteral], port: UInt16, in scope: CheckDefinition.Scope, _ tunnel: Tunnel,
        _ isOver: @Sendable () -> Bool
    ) async -> Finding {
        guard !addresses.contains(where: tunnel.isLeftOut) else { return .skipped(.localNetwork) }
        // An answer can hold an address the form would refuse: this Mac itself, or
        // one that is no single host. It is never tried, and another program may use
        // it, so the others cannot make a pass. IPv6 gets no socket.
        let usable = addresses.filter { $0.family == .ipv4 }
        guard usable.allSatisfy({ CheckDestination.isAllowed($0, in: scope) }) else { return .cutOff(.incomplete) }
        var withoutWay: Set<IPAddressLiteral> = []
        for address in usable {
            guard !isOver() else { return .cutOff(.timedOut) }
            switch await tunnel.skip(address) {
            case nil: break
            case .noRoute?: withoutWay.insert(address)
            case let reason?: return .skipped(reason)
            }
        }
        let seen = await attempt(addresses, usable: usable, port: port, in: scope, withoutWay, tunnel, isOver)
        // All at once: this comes after the deadline too, and a name can have
        // many addresses, each with a wait of its own.
        let reasons = await withTaskGroup(of: (Int, CheckSkip?).self) { group in
            for (index, address) in usable.enumerated() { group.addTask { (index, await tunnel.skip(address)) } }
            var found = [CheckSkip?](repeating: nil, count: usable.count)
            for await (index, reason) in group { found[index] = reason }
            return found
        }
        for (address, reason) in zip(usable, reasons) {
            // One that had no way was not tried, so it must still have none.
            if withoutWay.contains(address), reason == .noRoute { continue }
            if reason != nil || withoutWay.contains(address) { return .skipped(reason ?? .noRoute) }
        }
        return seen
    }

    private static func attempt(
        _ addresses: [IPAddressLiteral], usable: [IPAddressLiteral], port: UInt16, in scope: CheckDefinition.Scope,
        _ withoutWay: Set<IPAddressLiteral>, _ tunnel: Tunnel, _ isOver: @Sendable () -> Bool
    ) async -> Finding {
        var (refused, failed, notSent) = (0, 0, 0)
        for address in addresses.prefix(CheckRunner.maximumCandidates) {
            guard CheckDestination.isAllowed(address, in: scope) else { continue }
            guard usable.contains(address), !withoutWay.contains(address) else {
                notSent += 1
                continue
            }
            // The questions about the others, and their use, can have taken seconds.
            if usable.count > 1, let reason = await tunnel.skip(address) { return .skipped(reason) }
            guard !isOver() else { return .cutOff(.timedOut) }
            let outcome = await tunnel.sockets.connect(to: address, port: port)
            guard !isOver() else { return .cutOff(.timedOut) }
            switch outcome {
            case .connected: return .cutOff(.connected(address))
            case .refused: refused += 1
            case .failed: failed += 1
            case .notSent: notSent += 1
            case .interrupted: return .cutOff(.timedOut)
            }
        }
        if notSent == addresses.count { return .skipped(.noRoute) }
        guard refused + failed == addresses.count else { return .cutOff(.incomplete) }
        return .cutOff(failed == 0 ? .refused(candidates: refused) : .notConnected)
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
            case .failed, .notSent: return .notConnected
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
                case .failed, .notSent:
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
