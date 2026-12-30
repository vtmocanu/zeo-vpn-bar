import PrivilegedIPC
import VPNCore

/// Whole-batch, value-only simulation. No OS adapter, durable ownership proof,
/// journal, per-lease release or production apply authority is provided.
enum RequestedApplySimulation {
    enum Failure: Error, Equatable {
        case invalidLimit, inputLimitExceeded, invalidPlan, invalidScript, actionLimitExceeded, closedAttempt
        case claimedResource(Key)
    }

    enum Key: Hashable, Sendable {
        case route(IPPrefix, scope: UInt32?)
        case resolver(LeaseID)
    }

    struct RouteValue: Equatable, Sendable {
        let prefix: IPPrefix
        let nextHop: ProtectedRouteModel.NextHop
        let interfaceIndex: UInt32
        let scope: UInt32?
        let onLink: Bool
        let marked: Bool
    }

    struct DNSValue: Equatable, Sendable {
        let servers: [IPAddressLiteral]
        let domains: [DNSDomain]
        let searchDomains: [DNSDomain]
    }

    enum Value: Equatable, Sendable {
        case route(RouteValue), resolver(DNSValue)
    }

    enum Kind: Equatable, Sendable {
        case verifyForeignProtection, protection, tunnel, resolver
    }

    struct Operation: Equatable, Sendable {
        let kind: Kind
        let key: Key
        let value: Value
    }

    struct Intent: Sendable {
        let attemptID: AttemptID
        let operations: [Operation]
    }

    /// State is deliberately only observable fields and values. No generation,
    /// compare-and-swap, OS identity or hidden foreign-owner oracle exists.
    struct World {
        var resources: [Key: Value] = [:]
        // Helper-local bookkeeping, not an observable kernel/store generation.
        fileprivate var claimed: [Key: AttemptID] = [:]
        // This simulation retains at most 128 finished attempts per World.
        fileprivate var finishedAttempts: Set<AttemptID> = []

        init(resources: [Key: Value] = [:]) { self.resources = resources }
    }

    struct Faults {
        var failBegin = false
        var failBeforeOperation: Int?
        var loseAcknowledgement: Int?
        var failCommit = false
        var cancelBeforeOperation: Int?
        var failRemovals: Set<Key> = []
        var replaceBeforeRead: [Key: Value] = [:]
        var replaceAfterRead: [Key: Value] = [:]
        var disappearAfterRead: Set<Key> = []
    }

    enum Cause: Equatable, Sendable {
        case beginFailed, operationFailed(Int), ambiguousWrite(Int), commitFailed, cancelled
        case collision(Key), missingForeignProtection(Key), cleanupFailed(Key)
    }

    enum Event: Equatable, Sendable {
        case begin, committed, rollback
        case created(Kind, Key), verifiedForeign(Key), reusedForeign(Key)
        case read(Key), removed(Key), absent(Key), preservedChanged(Key), preservedAmbiguous(Key)
        case removalFailed(Key), protectionBlocked(Key), noLongerClaimed(Key)
    }

    fileprivate struct Receipt {
        let operation: Operation
    }

    struct Handle {
        let attemptID: AttemptID
        let originalCause: Cause?
        fileprivate let receipts: [Receipt]
        fileprivate let uncertain: [Operation]
        var pendingKeys: [Key] { receipts.map { $0.operation.key } + uncertain.map(\.key) }
    }

    struct Cleanup {
        let handle: Handle
        let events: [Event]
        let preservedForeign: [Key]
        let error: Cause?
    }

    struct Outcome {
        let committed: Bool
        let handle: Handle
        let events: [Event]
        let preservedForeign: [Key]
        let cleanupError: Cause?
    }

    /// Only a complete successful composition can become a batch. Every input
    /// collection is bounded before deriving keys/operations; values stay semantic,
    /// never dynamic-store entities or routing-socket messages.
    static func intent(from result: RequestedNetworkComposition.Result, attemptID: AttemptID,
                       interfaces: [LeaseID: UInt32], inputLimit: Int) throws -> Intent {
        guard inputLimit >= 0 else { throw Failure.invalidLimit }
        guard result.failure == nil, result.notEvaluatedFrom == nil,
              result.plan.leases.count <= 128, result.plan.protections.count <= 2_048
        else { throw Failure.invalidPlan }
        var remaining = inputLimit
        func charge(_ count: Int) throws {
            guard count <= remaining else { throw Failure.inputLimitExceeded }
            remaining -= count
        }
        try charge(interfaces.count)
        try charge(result.plan.leases.count)
        try charge(result.plan.protections.count)
        try charge(result.plan.nested.count)
        for protection in result.plan.protections { try charge(protection.references.count) }
        for lease in result.plan.leases {
            for count in [lease.baseRoutes.count, lease.dnsHostRoutes.count, lease.servers.count,
                          lease.domains.count, lease.searchDomains.count, lease.routeSkips.count,
                          lease.domainSkips.count, lease.searchDomainSkips.count,
                          lease.locallyRejectedServers.count, lease.unreachableServers.count] { try charge(count) }
        }
        let ids = Set(result.plan.leases.map(\.leaseID))
        guard ids.count == result.plan.leases.count, Set(interfaces.keys) == ids,
              interfaces.values.allSatisfy({ $0 > 0 }), Set(interfaces.values).count == interfaces.count
        else { throw Failure.invalidPlan }
        var verifies: [Operation] = []
        var protections: [Operation] = []
        var tunnels: [Operation] = []
        var resolvers: [Operation] = []
        for item in result.plan.protections {
            guard let index = item.underlying.interfaceIndex, index > 0,
                  !item.references.isEmpty, Set(item.references).count == item.references.count
            else { throw Failure.invalidPlan }
            let prefix = try RoutePrefixArithmetic.prefix(bytes: item.address.bytes,
                length: Int(item.address.bitWidth), family: item.address.family)
            let value = RouteValue(prefix: prefix, nextHop: item.underlying.nextHop, interfaceIndex: index,
                scope: item.underlying.scope, onLink: item.underlying.onLink,
                marked: item.reusesForeignHost ? item.underlying.hasProtocolMarker : true)
            let operation = Operation(kind: item.reusesForeignHost ? .verifyForeignProtection : .protection,
                key: .route(prefix, scope: value.scope), value: .route(value))
            if item.reusesForeignHost {
                guard item.underlying.prefix == prefix else { throw Failure.invalidPlan }
                verifies.append(operation)
            } else { protections.append(operation) }
        }
        for lease in result.plan.leases {
            let references = result.plan.protections.filter {
                !$0.reusesForeignHost && $0.references.contains(lease.leaseID)
            }.count
            guard let index = interfaces[lease.leaseID], lease.servers.count <= 3,
                  lease.domains.count <= 64, lease.searchDomains.count <= 8,
                  lease.baseRoutes.count + lease.dnsHostRoutes.count + references <= 512,
                  lease.domains.isEmpty || !lease.servers.isEmpty
            else { throw Failure.invalidPlan }
            for prefix in lease.baseRoutes + lease.dnsHostRoutes {
                let value = RouteValue(prefix: prefix, nextHop: .interface, interfaceIndex: index,
                    scope: nil, onLink: false, marked: true)
                tunnels.append(Operation(kind: .tunnel, key: .route(prefix, scope: nil), value: .route(value)))
            }
            if !lease.domains.isEmpty {
                resolvers.append(Operation(kind: .resolver, key: .resolver(lease.leaseID),
                    value: .resolver(DNSValue(servers: lease.servers, domains: lease.domains, searchDomains: lease.searchDomains))))
            }
        }
        guard protections.count + tunnels.count <= 2_048 else { throw Failure.invalidPlan }
        let operations = verifies + protections + tunnels + resolvers
        guard Set(operations.map(\.key)).count == operations.count else { throw Failure.invalidPlan }
        return Intent(attemptID: attemptID, operations: operations)
    }

    /// Six actions per row plus eight checkpoint actions conservatively bound
    /// apply plus rollback and trace work. Budget is checked BEFORE any effect,
    /// so an exhausted apply allowance cannot prevent its rollback. This bound
    /// is checked upfront, not dynamically metered. No two attempts may claim
    /// the same resource, including resources retained by a residual handle.
    static func apply(_ intent: Intent, world: inout World, faults: Faults = Faults(),
                      inputLimit: Int, actionLimit: Int) throws -> Outcome {
        try validate(intent.operations, world: world, faults: faults, inputLimit: inputLimit, actionLimit: actionLimit)
        guard !world.finishedAttempts.contains(intent.attemptID), world.finishedAttempts.count < 128 else { throw Failure.closedAttempt }
        for operation in intent.operations {
            if let owner = world.claimed[operation.key], owner != intent.attemptID {
                throw Failure.claimedResource(operation.key)
            }
        }
        for point in [faults.failBeforeOperation, faults.loseAcknowledgement] {
            if let point, !intent.operations.indices.contains(point) { throw Failure.invalidScript }
        }
        if let point = faults.cancelBeforeOperation, !(0...intent.operations.count).contains(point) { throw Failure.invalidScript }
        if let point = faults.loseAcknowledgement, intent.operations[point].kind == .verifyForeignProtection { throw Failure.invalidScript }
        world.finishedAttempts.insert(intent.attemptID)
        var events: [Event] = []
        var receipts: [Receipt] = []
        var uncertain: [Operation] = []
        var cause: Cause?
        if faults.cancelBeforeOperation == 0 { cause = .cancelled }
        else if faults.failBegin { cause = .beginFailed }
        else {
            events.append(.begin)
            for (index, operation) in intent.operations.enumerated() {
                if faults.cancelBeforeOperation == index { cause = .cancelled; break }
                if faults.failBeforeOperation == index { cause = .operationFailed(index); break }
                if operation.kind == .verifyForeignProtection {
                    guard world.resources[operation.key] == operation.value else {
                        cause = .missingForeignProtection(operation.key); break
                    }
                    events.append(.verifiedForeign(operation.key))
                } else if world.resources[operation.key] != nil {
                    if operation.kind == .protection {
                        events.append(.reusedForeign(operation.key))
                    } else {
                        // A production tunnel conflict is a skip plus DNS
                        // re-planning. This whole-batch prototype aborts instead.
                        cause = .collision(operation.key); break
                    }
                } else {
                    world.resources[operation.key] = operation.value
                    world.claimed[operation.key] = intent.attemptID
                    if faults.loseAcknowledgement == index {
                        uncertain.append(operation)
                        cause = .ambiguousWrite(index)
                        break
                    }
                    receipts.append(Receipt(operation: operation))
                    events.append(.created(operation.kind, operation.key))
                }
            }
            if cause == nil {
                if faults.cancelBeforeOperation == intent.operations.count { cause = .cancelled }
                else if faults.failCommit { cause = .commitFailed }
                else { events.append(.committed) }
            }
        }
        let handle = Handle(attemptID: intent.attemptID, originalCause: cause, receipts: receipts, uncertain: uncertain)
        if cause == nil { return Outcome(committed: true, handle: handle, events: events, preservedForeign: [], cleanupError: nil) }
        events.append(.rollback)
        // Raw caller input was already bounded. Rollback validates derived
        // rows as well, including up to 75 DNS members per newly created row;
        // do not exhaust its allowance by charging the same raw input twice.
        let (derivedLimit, overflow) = inputLimit.addingReportingOverflow(intent.operations.count * 200 + 129)
        let cleanup = try cleanup(handle, world: &world, faults: faults,
            inputLimit: overflow ? Int.max : derivedLimit, actionLimit: actionLimit)
        return Outcome(committed: false, handle: cleanup.handle, events: events + cleanup.events,
            preservedForeign: cleanup.preservedForeign, cleanupError: cleanup.error)
    }

    /// One bounded pass per invocation, no internal retry loop. Stop on the first
    /// removal error, keeping lower dependency layers and the original cause.
    /// Fields/value verification cannot detect an identical foreign replacement;
    /// deletion by key also retains the documented read/delete race. No CAS.
    /// Explicit tunnel removal is only a simulation choice, not a production
    /// disconnect/interface-purge contract. An empty rollback trace is harmless.
    static func cleanup(_ handle: Handle, world: inout World, faults: Faults = Faults(),
                        inputLimit: Int, actionLimit: Int) throws -> Cleanup {
        let operations = handle.receipts.map(\.operation) + handle.uncertain
        try validate(operations, world: world, faults: faults, inputLimit: inputLimit, actionLimit: actionLimit, ordered: false)
        var events: [Event] = []
        var preserved: [Key] = []
        var uncertain: [Operation] = []
        for operation in handle.uncertain {
            guard world.claimed[operation.key] == handle.attemptID else {
                events.append(.noLongerClaimed(operation.key)); continue
            }
            events.append(.read(operation.key))
            if world.resources[operation.key] == nil {
                events.append(.absent(operation.key))
                world.claimed.removeValue(forKey: operation.key)
            }
            else {
                uncertain.append(operation)
                preserved.append(operation.key)
                events.append(.preservedAmbiguous(operation.key))
            }
        }
        var receipts = handle.receipts
        var error: Cause?
        while let receipt = receipts.last {
            let operation = receipt.operation
            guard world.claimed[operation.key] == handle.attemptID else {
                events.append(.noLongerClaimed(operation.key)); receipts.removeLast(); continue
            }
            if operation.kind == .protection && uncertain.contains(where: { $0.kind == .tunnel }) {
                events.append(.protectionBlocked(operation.key))
                break
            }
            if let replacement = faults.replaceBeforeRead[operation.key] { world.resources[operation.key] = replacement }
            events.append(.read(operation.key))
            guard let current = world.resources[operation.key] else {
                events.append(.absent(operation.key))
                world.claimed.removeValue(forKey: operation.key)
                receipts.removeLast(); continue
            }
            guard current == operation.value else {
                preserved.append(operation.key)
                events.append(.preservedChanged(operation.key))
                // Lose deletion authority but keep a claim/tombstone until
                // absent. In particular, changed tunnels retain dependencies.
                uncertain.append(operation)
                receipts.removeLast()
                continue
            }
            if let replacement = faults.replaceAfterRead[operation.key] { world.resources[operation.key] = replacement }
            if faults.disappearAfterRead.contains(operation.key) { world.resources.removeValue(forKey: operation.key) }
            if faults.failRemovals.contains(operation.key) {
                error = .cleanupFailed(operation.key)
                events.append(.removalFailed(operation.key))
                break
            }
            if world.resources.removeValue(forKey: operation.key) == nil { events.append(.absent(operation.key)) }
            else { events.append(.removed(operation.key)) }
            world.claimed.removeValue(forKey: operation.key)
            receipts.removeLast()
        }
        return Cleanup(handle: Handle(attemptID: handle.attemptID, originalCause: handle.originalCause ?? error,
            receipts: receipts, uncertain: uncertain), events: events, preservedForeign: preserved, error: error)
    }

    private static func validate(_ operations: [Operation], world: World, faults: Faults,
                                 inputLimit: Int, actionLimit: Int, ordered: Bool = true) throws {
        guard inputLimit >= 0, actionLimit >= 0 else { throw Failure.invalidLimit }
        guard operations.count <= 4_224, actionLimit >= operations.count * 6 + 8 else { throw Failure.actionLimitExceeded }
        var remaining = inputLimit
        for count in [operations.count, world.resources.count, world.claimed.count, world.finishedAttempts.count, faults.failRemovals.count,
                      faults.replaceBeforeRead.count, faults.replaceAfterRead.count, faults.disappearAfterRead.count] {
            guard count <= remaining else { throw Failure.inputLimitExceeded }
            remaining -= count
        }
        func validateValue(_ value: Value, key: Key) throws {
            switch (key, value) {
            case let (.route(prefix, scope), .route(route)):
                guard prefix == route.prefix, scope == route.scope, route.interfaceIndex > 0,
                      scope == nil || scope == route.interfaceIndex else { throw Failure.invalidPlan }
            case (.resolver, .resolver(let dns)):
                guard !dns.servers.isEmpty, dns.servers.count <= 3, !dns.domains.isEmpty,
                      dns.domains.count <= 64, dns.searchDomains.count <= 8 else { throw Failure.invalidPlan }
                for count in [dns.servers.count, dns.domains.count, dns.searchDomains.count] {
                    guard count <= remaining else { throw Failure.inputLimitExceeded }
                    remaining -= count
                }
            default: throw Failure.invalidPlan
            }
        }
        guard Set(operations.map(\.key)).count == operations.count else { throw Failure.invalidPlan }
        var lastRank = 0
        for operation in operations {
            let rank: Int
            switch operation.kind {
            case .verifyForeignProtection: rank = 0
            case .protection: rank = 1
            case .tunnel: rank = 2
            case .resolver: rank = 3
            }
            guard !ordered || rank >= lastRank else { throw Failure.invalidPlan }
            lastRank = rank
            if case .resolver = operation.key {
                guard operation.kind == .resolver else { throw Failure.invalidPlan }
            } else {
                guard operation.kind != .resolver else { throw Failure.invalidPlan }
            }
            try validateValue(operation.value, key: operation.key)
        }
        for (key, value) in world.resources { try validateValue(value, key: key) }
        for (key, value) in faults.replaceBeforeRead { try validateValue(value, key: key) }
        for (key, value) in faults.replaceAfterRead { try validateValue(value, key: key) }
    }
}
