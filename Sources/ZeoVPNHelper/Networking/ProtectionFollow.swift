import PrivilegedIPC
import VPNCore

/// What one look at the Mac's way out did to the protections.
struct ProtectionFollow: Equatable, Sendable {
    /// Records that now name another way, or stand again.
    var settled = 0
    /// Each has a record with a write whose result is not known.
    var unresolvedHolders: [NetworkOwnership.Attempt] = []
    /// The leases that must end: they need the protection of that write, or
    /// their route has a protected address in the tunnel.
    var unproven: Set<LeaseID> = []
}

extension NetworkOwnership.Table {
    /// Makes the installed protections name the way the Mac has now: after a
    /// change of the main network they name the old router, or went with it.
    ///
    /// In this order: a standing record is changed in place, so its key is
    /// never empty; a record whose key is empty is added again; a system
    /// resolver that is new gets its protection; one that is no longer the
    /// Mac's loses it. Without a single usable next hop, with a row of
    /// somebody else at the key, or with facts that cannot be read, nothing
    /// is written and the next look decides again. A change of the gateway's
    /// kind under a standing record is not made: that is not proven in place
    /// (`Repoint.executable`), and a delete first would leave the key empty.
    ///
    /// The first write that is not proven stops the look. Only the removals,
    /// which come last, do not depend on each other: each is tried by itself.
    ///
    /// Whatever was written or not, the kernel's own choice counts at the
    /// end: an address that it routes into a tunnel at two looks of
    /// `observer`, while the Mac has another way to it, ends the leases that
    /// cover it. Without any other way nothing of the VPN gets out either,
    /// and the look waits for one.
    mutating func follow(facts: NetworkOwnership.ReleaseFacts, helperTunnels: Set<UInt32>, observer: NetworkOwnership.Attempt) -> ProtectionFollow {
        var result = settleProtections(facts: facts, helperTunnels: helperTunnels)
        if result.unproven.isEmpty { result.unproven = exposedLeases(facts: facts, helperTunnels: helperTunnels, observer: observer) }
        return result
    }

    private mutating func exposedLeases(facts: NetworkOwnership.ReleaseFacts, helperTunnels: Set<UInt32>, observer: NetworkOwnership.Attempt) -> Set<LeaseID> {
        let before = exposed, gateways = live, attempts = self.attempts
        exposed = [:]
        var ending: Set<LeaseID> = []
        for address in Set(gateways.map(\.gatewayAddress) + (facts.snapshot.systemResolvers() ?? [])) {
            let covering = view.tunnelRoutes.filter { $0.route.prefix.contains(address) }
            guard !covering.isEmpty, let host = IPPrefix(rawValue: "\(address.rawValue)/\(address.bitWidth)") else { continue }
            let owners = gateways.filter { $0.gatewayAddress == address }.map(\.leaseID)
            // No answer proves nothing: a route of a tunnel covers it. The
            // table is read after the kernel's answer.
            let selected = try? facts.routes.get(host, scope: nil), rows = try? facts.routes.routes(of: address.family)
            if let selected {
                guard helperTunnels.contains(selected.interfaceIndex) else { continue }
                // A VPN's own DNS server that the Mac asks too: exactly the
                // host route that the helper added for that server is meant.
                if owners.isEmpty, selected.prefix == host, let rows, view.tunnelRoutes.contains(where: {
                    $0.dnsServer && $0.route.prefix == host && $0.route.interfaceIndex == selected.interfaceIndex
                        && DNSServerRoutes.observe($0.route, in: rows) == .matching
                }) { continue }
            }
            // Unscoped rows only, as for the choice of the next hop: a
            // protection cannot use another one, and a virtual machine's
            // network has one for good. That the VPN's own connection does
            // not use one either is assumed, not measured. An unreadable
            // table counts as a way.
            if let rows, !rows.contains(where: { !$0.isScoped && $0.isUp && !helperTunnels.contains($0.interfaceIndex) && $0.prefix.contains(address) }) { continue }
            if let first = before[address], first == observer {
                ending.formUnion(covering.map(\.owner) + owners)
            }
            // Of an attempt that is over, no second look comes.
            exposed[address] = before[address].flatMap { attempts.contains($0) ? $0 : nil } ?? observer
        }
        return ending
    }

    private mutating func settleProtections(facts: NetworkOwnership.ReleaseFacts, helperTunnels: Set<UInt32>) -> ProtectionFollow {
        var result = ProtectionFollow()
        /// Every protection that is needed stands, so an old one may go.
        var isComplete = true
        pruneRemoved(facts: facts)
        guard !view.tunnelRoutes.isEmpty || !view.protections.isEmpty, let resolvers = facts.snapshot.systemResolvers() else { return result }
        // Usually no VPN's route covers a server, and there is nothing to read.
        let targets = live.map(\.gatewayAddress) + resolvers
        guard !view.protections.isEmpty || targets.contains(where: { target in view.tunnelRoutes.contains { $0.route.prefix.contains(target) } }),
              let v4 = try? facts.routes.routes(of: .ipv4), let v6 = try? facts.routes.routes(of: .ipv6) else { return result }
        let rows = v4 + v6
        let input = RouteReleasePlan.Input(
            releasing: nil, releasedTunnelIndex: nil, leases: live, ownership: view, remaining: [],
            helperTunnelInterfaces: helperTunnels, helperTunnelHosts: leases.flatMap(\.hosts),
            localNetworks: facts.snapshot.localNetworks(), systemResolvers: resolvers, kernelRoutes: rows,
            journaledProtections: facts.ledger.allProtectionRoutes(), executesRepoints: facts.repointsEnabled)
        guard let plan = try? RouteReleasePlan.make(input) else { return result }

        /// False when the look must stop here.
        func proceed(_ outcome: NetworkOwnership.Placement, holder: NetworkOwnership.Attempt, references: [LeaseID]) -> Bool {
            switch outcome {
            case .placed: result.settled += 1
            case .nothingWritten: isComplete = false
            case .unresolved:
                result.unresolvedHolders = [holder]
                result.unproven = Set(references).union([holder.leaseID])
                return false
            }
            return true
        }

        isComplete = plan.pending.isEmpty
        // A record without a next hop to choose stays as it is.
        let undecided = Set(plan.pending.map(\.retained.record.key))
        for kept in plan.retained where !undecided.contains(kept.record.key) {
            guard let attempt = attempt(of: kept.holder), let request = kept.record.request else { isComplete = false; continue }
            let holder = NetworkOwnership.Attempt(leaseID: kept.holder, attemptID: attempt)
            let repoint = plan.repoints.first { $0.current == kept.record }
            let target: LeaseJournalSnapshot.ProtectionRoute, outcome: NetworkOwnership.Placement
            switch ProtectionRouteMatcher.observe(request, in: rows) {
            case .foreign: isComplete = false; continue
            case .matching:
                guard let repoint, facts.repointsEnabled, repoint.executable else { continue }
                target = repoint.applied
                outcome = NetworkOwnership.move(repoint, holder: holder, facts: facts)
            case .absent:
                target = (repoint?.target ?? kept.record).settled(.applied)
                outcome = NetworkOwnership.place(target, instead: kept.record, holder: holder, facts: facts)
            }
            guard proceed(outcome, holder: holder, references: kept.references) else { return result }
            if outcome == .placed, let index = view.protections.firstIndex(where: { $0.record == kept.record }) {
                view.protections[index] = .init(holder: kept.holder, record: target, references: kept.references)
            }
        }
        for planned in plan.installs {
            guard let attempt = attempt(of: planned.holder) else { isComplete = false; continue }
            let holder = NetworkOwnership.Attempt(leaseID: planned.holder, attemptID: attempt)
            let outcome = NetworkOwnership.place(planned.record.settled(.applied), instead: nil, holder: holder, facts: facts)
            guard proceed(outcome, holder: holder, references: planned.references) else { return result }
            if outcome == .placed { adopt(shared: [], new: [planned]) }
        }
        // What no tunnel route covers any more, as when a local network took
        // the range, needs no protection; it comes back with that route. An
        // empty list of resolvers is a network in between.
        let gateways = Set(live.map { "\($0.gatewayAddress.rawValue)/\($0.gatewayAddress.bitWidth)" })
        let limit = NetworkOwnership.removalLimit()
        for deletion in isComplete ? plan.deletions : [] where !resolvers.isEmpty || gateways.contains(deletion.record.destination) {
            guard let attempt = attempt(of: deletion.holder) else { continue }
            let holder = NetworkOwnership.Attempt(leaseID: deletion.holder, attemptID: attempt)
            let left = NetworkOwnership.removeProtections([deletion.record.key], holder: holder, facts: facts, limit: limit)
            // Nobody needs it, so no VPN ends for it. A record that is still
            // `applied` was not touched and is looked at again.
            if !left.contains(deletion.record) {
                view.protections.removeAll { $0.record == deletion.record }
                if !left.isEmpty, !result.unresolvedHolders.contains(holder) { result.unresolvedHolders.append(holder) }
            }
            guard left.isEmpty || ContinuousClock.now < limit else { return result }
        }
        return result
    }

    /// Prunes what earlier removals left open, for every attempt here and for
    /// `leaving`, which a first release took out already.
    func pruneRemoved(facts: NetworkOwnership.ReleaseFacts, leaving: NetworkOwnership.Attempt? = nil) {
        for holder in attempts.union([leaving].compactMap { $0 }) { _ = NetworkOwnership.pruneRemoved(holder: holder, facts: facts) }
    }
}

extension NetworkOwnership {
    /// Removes the holder's protections in `keys` through the guarded cleanup
    /// and returns those that the journal still has. One that is not `applied`
    /// any more is no installed protection: the caller's table must drop it,
    /// or every later plan is refused. Its delete is never sent again; it is
    /// pruned once its key is empty (`pruneRemoved`).
    ///
    /// Each is tried by itself: one that does not finish stops no other. Only
    /// after `limit` a failure ends it, since a routing socket without an
    /// answer costs seconds for each, and the section waits meanwhile.
    static func removeProtections(_ keys: Set<String>, holder: Attempt, facts: ReleaseFacts,
                                  limit: ContinuousClock.Instant = removalLimit()) -> [LeaseJournalSnapshot.ProtectionRoute] {
        func journaled() -> [LeaseJournalSnapshot.ProtectionRoute] {
            facts.ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID)
        }
        var isClean = true
        for key in journaled().map(\.key) where keys.contains(key) {
            let outcome = ProtectionCleanup.run(journaled(), keys: [key], table: facts.routes) {
                facts.ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: $0)
            }
            if outcome.isClean { continue }
            isClean = false
            guard ContinuousClock.now < limit else { break }
        }
        // The route can have gone although the removal stopped.
        return isClean ? [] : pruneRemoved(holder: holder, facts: facts).filter { keys.contains($0.key) }
    }

    /// Until when a removal is still tried after another one did not finish.
    static func removalLimit() -> ContinuousClock.Instant { .now.advanced(by: .seconds(4)) }

    /// Takes the holder's `removing` records whose key is proven empty out of
    /// the journal, and returns the records it has then. Whatever stands at
    /// such a key may be somebody else's, also a row like ours: it is kept.
    /// With `left`, for a VPN whose program and tunnel are gone, every record
    /// with an empty key goes: nobody adds its route any more.
    static func pruneRemoved(holder: Attempt, facts: ReleaseFacts, left: Bool = false) -> [LeaseJournalSnapshot.ProtectionRoute] {
        let before = facts.ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID)
        let next = before.filter { record in
            guard left || record.phase == .removing, let request = record.request,
                  let rows = try? facts.routes.routes(of: request.prefix.address.family) else { return true }
            return ProtectionRouteMatcher.observe(request, in: rows) != .absent
        }
        guard next != before, facts.ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: next) else {
            return before
        }
        return next
    }

    /// What became of one protection's write.
    enum Placement: Equatable, Sendable {
        /// Read back exactly, and journaled as `applied`.
        case placed
        /// Proven unchanged, with the journal as before.
        case nothingWritten
        /// Not proven either way: the journal keeps the record as last
        /// written, for the guarded cleanup.
        case unresolved
    }

    /// `repoint` for a look that may come again. The record goes back when
    /// nothing of ours was written: no change was sent, because the old row
    /// had gone or could not be read, or the kernel refused it. A refusal is
    /// proven by the old row still standing or by an empty key, since a
    /// change never creates a route.
    static func move(_ repoint: RouteSlicePlan.CrossLeasePlan.Repoint, holder: Attempt, facts: ReleaseFacts) -> Placement {
        guard let failure = self.repoint(repoint, holder: holder, ledger: facts.ledger, routes: facts.routes) else { return .placed }
        var left = facts.ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID)
        if left.contains(repoint.current) { return .nothingWritten }
        guard let index = left.firstIndex(of: repoint.target.changing(from: repoint.current)) else { return .unresolved }
        switch failure {
        case .replacedBeforeChange: break
        case .routeWrite:
            guard let request = repoint.current.request, let rows = try? facts.routes.routes(of: request.prefix.address.family),
                  ProtectionRouteMatcher.observe(request, in: rows) != .foreign else { return .unresolved }
        default: return .unresolved
        }
        left[index] = repoint.current
        return facts.ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: left) ? .nothingWritten : .unresolved
    }

    /// Adds `target` (as `applied`) at an empty key, in place of `current`'s
    /// record or as a new one. Unlike `install`, an add that is proven to
    /// have left the key empty takes the intent back: the network may not
    /// carry the route yet. After a failed add a matching row proves no
    /// owner, somebody else may have written the same one.
    static func place(_ target: LeaseJournalSnapshot.ProtectionRoute, instead current: LeaseJournalSnapshot.ProtectionRoute?,
                      holder: Attempt, facts: ReleaseFacts) -> Placement {
        func write(_ routes: [LeaseJournalSnapshot.ProtectionRoute]) -> Bool {
            facts.ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: routes)
        }
        guard let request = target.request else { return .nothingWritten }
        let before = facts.ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID)
        var committed = before
        let index: Int
        if let current {
            guard let found = before.firstIndex(of: current) else { return .nothingWritten }
            index = found
            committed[index] = target.settled(.intent)
        } else {
            guard !before.contains(where: { $0.key == target.key }) else { return .nothingWritten }
            index = before.count
            committed.append(target.settled(.intent))
        }
        guard write(committed) else {
            return facts.ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID) == before ? .nothingWritten : .unresolved
        }
        var isAdded = false
        do { try facts.routes.add(request); isAdded = true } catch RouteTableError.exists {
            // Somebody else's row came first; the kernel wrote nothing.
            return write(before) ? .nothingWritten : .unresolved
        } catch {}
        guard let rows = try? facts.routes.routes(of: request.prefix.address.family) else { return .unresolved }
        switch ProtectionRouteMatcher.observe(request, in: rows) {
        case .matching:
            guard isAdded else { return .unresolved }
            committed[index] = target
            return write(committed) ? .placed : .unresolved
        case .absent: return write(before) ? .nothingWritten : .unresolved
        case .foreign: return .unresolved
        }
    }
}
