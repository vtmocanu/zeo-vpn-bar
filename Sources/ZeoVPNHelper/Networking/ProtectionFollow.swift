import PrivilegedIPC
import VPNCore

/// What one look at the Mac's way out did to the protections.
struct ProtectionFollow: Equatable, Sendable {
    /// Records that now name another way, or stand again.
    var settled = 0
    /// Its record has a write whose result is not known.
    var unresolvedHolder: NetworkOwnership.Attempt?
    /// The leases that need the protection of that write.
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
    /// Between the network's change and this look the address of an empty key
    /// may be routed into a tunnel. Only the look's interval bounds that.
    /// The first write that is not proven stops the look.
    mutating func follow(facts: NetworkOwnership.ReleaseFacts, helperTunnels: Set<UInt32>) -> ProtectionFollow {
        var result = ProtectionFollow()
        guard !view.tunnelRoutes.isEmpty, let resolvers = facts.snapshot.systemResolvers() else { return result }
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
            case .nothingWritten: break
            case .unresolved:
                result.unresolvedHolder = holder
                result.unproven = Set(references).union([holder.leaseID])
                return false
            }
            return true
        }

        // A record without a next hop to choose stays as it is.
        let undecided = Set(plan.pending.map(\.retained.record.key))
        for kept in plan.retained where !undecided.contains(kept.record.key) {
            guard let attempt = attempt(of: kept.holder), let request = kept.record.request else { continue }
            let holder = NetworkOwnership.Attempt(leaseID: kept.holder, attemptID: attempt)
            let repoint = plan.repoints.first { $0.current == kept.record }
            let target: LeaseJournalSnapshot.ProtectionRoute, outcome: NetworkOwnership.Placement
            switch ProtectionRouteMatcher.observe(request, in: rows) {
            case .foreign: continue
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
            guard let attempt = attempt(of: planned.holder) else { continue }
            let holder = NetworkOwnership.Attempt(leaseID: planned.holder, attemptID: attempt)
            let outcome = NetworkOwnership.place(planned.record.settled(.applied), instead: nil, holder: holder, facts: facts)
            guard proceed(outcome, holder: holder, references: planned.references) else { return result }
            if outcome == .placed { adopt(shared: [], new: [planned]) }
        }
        // Only what protected a resolver goes: a VPN's own server keeps its
        // route until its release. An empty list is a network in between.
        let gateways = Set(live.map { "\($0.gatewayAddress.rawValue)/\($0.gatewayAddress.bitWidth)" })
        for deletion in resolvers.isEmpty ? [] : plan.deletions where !gateways.contains(deletion.record.destination) {
            guard let attempt = attempt(of: deletion.holder) else { continue }
            let holder = NetworkOwnership.Attempt(leaseID: deletion.holder, attemptID: attempt)
            let all = facts.ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID)
            let cleanup = ProtectionCleanup.run(all, keys: [deletion.record.key], table: facts.routes) {
                facts.ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: $0)
            }
            guard cleanup.isClean else {
                // Nobody needs it, so no VPN ends for it. A record that is
                // still `applied` was not touched and is looked at again.
                if !cleanup.remaining.contains(deletion.record) { result.unresolvedHolder = holder }
                return result
            }
            view.protections.removeAll { $0.record == deletion.record }
        }
        return result
    }
}

extension NetworkOwnership {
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

    /// `repoint` for a look that may come again: a refusal before the first
    /// journal write left everything as it was, and a change that the kernel
    /// refused, proven by the old row still standing, is taken back.
    static func move(_ repoint: RouteSlicePlan.CrossLeasePlan.Repoint, holder: Attempt, facts: ReleaseFacts) -> Placement {
        guard let failure = self.repoint(repoint, holder: holder, ledger: facts.ledger, routes: facts.routes) else { return .placed }
        var left = facts.ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID)
        if left.contains(repoint.current) { return .nothingWritten }
        guard case .routeWrite = failure, let request = repoint.current.request,
              let index = left.firstIndex(of: repoint.target.changing(from: repoint.current)),
              let rows = try? facts.routes.routes(of: request.prefix.address.family),
              ProtectionRouteMatcher.observe(request, in: rows) == .matching else { return .unresolved }
        left[index] = repoint.current
        return facts.ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: left) ? .nothingWritten : .unresolved
    }

    /// Adds `target` (as `applied`) at an empty key, in place of `current`'s
    /// record or as a new one. Unlike `install`, an add that is proven to
    /// have left the key empty takes the intent back: the network may not
    /// carry the route yet.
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
        do { try facts.routes.add(request) } catch RouteTableError.exists {
            // Somebody else's row came first; the kernel wrote nothing.
            return write(before) ? .nothingWritten : .unresolved
        } catch {}
        // Judged by the read, not by the reply, which can be lost.
        guard let rows = try? facts.routes.routes(of: request.prefix.address.family) else { return .unresolved }
        switch ProtectionRouteMatcher.observe(request, in: rows) {
        case .matching:
            committed[index] = target
            return write(committed) ? .placed : .unresolved
        case .absent: return write(before) ? .nothingWritten : .unresolved
        case .foreign: return .unresolved
        }
    }
}
