import VPNCore

/// One run of one check under one deadline.
enum CheckRun {
    /// What the work can say, and until when.
    private enum Finding: Sendable {
        /// Holds only if it was made before the deadline.
        case decided(CheckObservation)
        /// What was already known when the deadline came.
        case cutOff(CheckObservation)
    }

    static func result(of check: CheckDefinition, transport: any CheckTransport, clock: some Clock<Duration>) async -> CheckResult {
        // Fixed before anything starts, so no delay in starting moves it.
        let start = clock.now
        let deadline = start.advanced(by: .seconds(check.timeout.rawValue))
        let isOver: @Sendable () -> Bool = { clock.now >= deadline }
        let observation = await withTaskGroup(of: CheckObservation?.self) { group in
            group.addTask {
                switch await observe(check, transport, isOver) {
                case .cutOff(let observation): return observation
                // The transport can answer late, also with a success.
                case .decided(let observation): return isOver() ? .timedOut : observation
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
            return (await group.next() ?? nil) ?? .timedOut
        }
        return CheckResult(
            id: check.id, revision: check.revision, observation: observation,
            verdict: check.verdict(for: observation), elapsed: start.duration(to: clock.now)
        )
    }

    private static func observe(_ check: CheckDefinition, _ transport: any CheckTransport, _ isOver: @Sendable () -> Bool) async -> Finding {
        // The timer cancels a little after the deadline, so everything that
        // starts network work looks at the clock itself.
        guard !isOver() else { return .cutOff(.timedOut) }
        switch check.kind {
        case .tcpConnect(let endpoint, _):
            if let address = IPAddressLiteral(rawValue: endpoint.host) {
                return .decided(await connect(to: address, port: endpoint.port, transport))
            }
            return .decided(await connect(toHost: endpoint.host, port: endpoint.port, transport, isOver))
        case .resolverQuery(let resolver, let name, _):
            let question = DNSQuestion(name: name, type: check.askedFamily == .ipv6 ? .aaaa : .a)
            let observation = await transport.query(question, resolver: resolver)
            // Also true, and more exact, after the deadline.
            return observation == .noMatchingReply ? .cutOff(observation) : .decided(observation)
        case .systemLookup(let name, _):
            return await lookUp(name.rawValue, for: check, transport, isOver)
        }
    }

    private static func connect(to address: IPAddressLiteral, port: UInt16, _ transport: any CheckTransport) async -> CheckObservation {
        switch await transport.connect(to: address, port: port) {
        case .connected: return .connected(address)
        case .refused: return .refused(candidates: 1)
        case .failed: return .notConnected
        case .interrupted: return .timedOut
        }
    }

    /// Tries a name's addresses in the order they arrive, while the lookup goes
    /// on. "Refused" needs every address of a settled lookup to have refused.
    private static func connect(
        toHost host: String, port: UInt16, _ transport: any CheckTransport, _ isOver: @Sendable () -> Bool
    ) async -> CheckObservation {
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
                switch await transport.connect(to: address, port: port) {
                case .connected:
                    _ = await lookup.finish()
                    return .connected(address)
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
