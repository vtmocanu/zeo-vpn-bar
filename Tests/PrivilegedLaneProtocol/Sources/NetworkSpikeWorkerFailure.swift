import Foundation

/// Diagnostic context only, never authority to mutate or clean up a resource.
public enum NetworkSpikeWorkerStage: String, Codable, Sendable {
    case dispatch, baseline, caseSetup, caseOperation, caseCleanup
    case tunnelSelect, tunnelOpen, tunnelConfigure, routeAdd, descriptorDuplicate, responderStart
    case detachClose, detachObserve
    /// Measurement 13: the host guard write, and the scoped tunnel route write.
    case coexistenceGuardWrite, coexistenceRouteWrite
}

public enum NetworkSpikeWorkerErrorID: String, Codable, Sendable {
    case unexpected, protocolViolation, worker, baseline, cleanup, interrupted, identity
    case tunnelUnitsExhausted, tunnelBusy, tunnelName, tunnelSystem, posix
    case channelTruncated, channelIO, channelInvalid, encoding, decoding
    case lookupClientRefused, lookupClientFailed
    case routePresentBeforeAdd, routeObservationUnavailable
    /// Measurement 13 write evidence after a grant; the intent stays for guarded cleanup.
    case kernelRefused, keyOccupied, mutationUncertain, unexpectedReadback
}

/// Why a fixture route add was refused, from the same route dump that decided
/// it. Allowlisted: the fixed prefix ID, the state, the failing observation
/// stage with a Darwin errno, and per-row interface and flag classes; never
/// interface names, units, indexes or addresses. Ownership by a manifest is not
/// inferred from these fields.
public struct NetworkSpikeRouteConflict: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable { case matches, changed, unavailable }
    public enum Stage: String, Codable, Sendable { case identity, dump, parse }
    public enum InterfaceKind: String, Codable, Sendable { case tunnel, ethernet, loopback, bridge, other, absent }
    public enum GatewayFamily: String, Codable, Sendable { case link, inet, inet6, none, other }
    public enum Flag: String, Codable, Sendable, CaseIterable {
        case up, gateway, host, reject, dynamic, modified, done, cloning, xresolve, llinfo, `static`, blackhole
        case proto2, proto1, prcloning, wascloned, proto3, local, broadcast, multicast, ifscope, condemned, ifref, proxy, router
        case delclone, noifref, pinned, dead, global
    }
    public struct Row: Codable, Equatable, Sendable {
        public let expectedInterface: Bool
        /// The interface currently holding the row's index, read after the dump.
        public let interfaceKindNow: InterfaceKind
        public let flags: [Flag]
        public let otherFlagBits: Bool
        public let gatewayFamily: GatewayFamily
        public let gatewayIndexMatchesExpected: Bool
        /// A kernel-cloned host route scoped to another interface: a distinct
        /// radix key, counted but not treated as a conflict.
        public let ignoredAsScopedClone: Bool
        public init(expectedInterface: Bool, interfaceKindNow: InterfaceKind, flags: [Flag], otherFlagBits: Bool,
                    gatewayFamily: GatewayFamily, gatewayIndexMatchesExpected: Bool, ignoredAsScopedClone: Bool = false) {
            self.ignoredAsScopedClone = ignoredAsScopedClone
            self.expectedInterface = expectedInterface; self.interfaceKindNow = interfaceKindNow
            self.flags = Array(Set(flags)).sorted { $0.rawValue < $1.rawValue }; self.otherFlagBits = otherFlagBits
            self.gatewayFamily = gatewayFamily; self.gatewayIndexMatchesExpected = gatewayIndexMatchesExpected
        }
    }
    public static let maximumRows = 4

    public let prefix: NetworkSpikeRoutePrefix
    public let state: State
    public let stage: Stage?
    public let errnoCode: Int32?
    public let matchingRows: UInt16
    public let rows: [Row]

    public init?(prefix: NetworkSpikeRoutePrefix, state: State, stage: Stage?, errnoCode: Int32?, matchingRows: UInt32, rows: [Row]) {
        // Rows never exceed the counted matches (a partial parse counts before
        // recording); only an unavailable observation has a stage or errno.
        guard rows.count <= Self.maximumRows, UInt32(rows.count) <= matchingRows,
              state == .unavailable || (stage == nil && errnoCode == nil) else { return nil }
        self.prefix = prefix; self.state = state; self.stage = stage
        self.errnoCode = errnoCode.flatMap { (1...106).contains($0) ? $0 : nil }
        self.matchingRows = UInt16(min(matchingRows, UInt32(UInt16.max))); self.rows = rows
    }
    private enum CodingKeys: String, CodingKey { case prefix, state, stage, errnoCode, matchingRows, rows }
    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let code = try values.decodeIfPresent(Int32.self, forKey: .errnoCode)
        guard code == nil || (1...106).contains(code!),
              let value = Self(prefix: try values.decode(NetworkSpikeRoutePrefix.self, forKey: .prefix),
                               state: try values.decode(State.self, forKey: .state),
                               stage: try values.decodeIfPresent(Stage.self, forKey: .stage), errnoCode: code,
                               matchingRows: UInt32(try values.decode(UInt16.self, forKey: .matchingRows)),
                               rows: try values.decode([Row].self, forKey: .rows))
        else { throw DecodingError.dataCorruptedError(forKey: .rows, in: values, debugDescription: "invalid route conflict") }
        self = value
    }
}

/// Context for a fixture route add: the number of kernel-cloned scoped host
/// routes for the same address observed before the add, emitted only after the
/// add succeeds. It does not prove they remained at acknowledgement.
/// Diagnostics only.
public struct NetworkSpikeRouteContext: Codable, Equatable, Sendable {
    public let prefix: NetworkSpikeRoutePrefix
    public let ignoredScopedClones: UInt16
    public init?(prefix: NetworkSpikeRoutePrefix, ignoredScopedClones: UInt32) {
        guard ignoredScopedClones > 0 else { return nil }
        self.prefix = prefix; self.ignoredScopedClones = UInt16(min(ignoredScopedClones, UInt32(UInt16.max)))
    }
    private enum CodingKeys: String, CodingKey { case prefix, ignoredScopedClones }
    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        guard let value = Self(prefix: try values.decode(NetworkSpikeRoutePrefix.self, forKey: .prefix),
                               ignoredScopedClones: UInt32(try values.decode(UInt16.self, forKey: .ignoredScopedClones)))
        else { throw DecodingError.dataCorruptedError(forKey: .ignoredScopedClones, in: values, debugDescription: "no ignored rows") }
        self = value
    }
}

/// The parent's stdout form of a route context, with its case and method.
public struct NetworkSpikeRouteContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "routeContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeRouteContext
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeRouteContext) {
        self.caseID = caseID; self.method = method; self.context = context
    }
}

public struct NetworkSpikeWorkerFailure: Error, Codable, Equatable, Sendable {
    public let stage: NetworkSpikeWorkerStage
    public let errorID: NetworkSpikeWorkerErrorID
    public let errnoCode: Int32?
    public let routeConflict: NetworkSpikeRouteConflict?
    /// Measurement 13 only: the phase whose write failed, where it stopped,
    /// and the fresh readback of its key afterwards.
    public let coexistencePhase: NetworkSpikeCoexistencePhaseKind?
    public let writeStage: NetworkSpikeWriteStage?
    public let readback: NetworkSpikeResourceState?

    public init(stage: NetworkSpikeWorkerStage, errorID: NetworkSpikeWorkerErrorID, errnoCode: Int32? = nil,
                routeConflict: NetworkSpikeRouteConflict? = nil, coexistencePhase: NetworkSpikeCoexistencePhaseKind? = nil,
                writeStage: NetworkSpikeWriteStage? = nil, readback: NetworkSpikeResourceState? = nil) {
        self.stage = stage; self.errorID = errorID
        // Darwin errno values are small positive integers. Never forward an
        // arbitrary error domain/code or a stale ambient errno.
        self.errnoCode = errnoCode.flatMap { (1...106).contains($0) ? $0 : nil }
        self.routeConflict = routeConflict; self.coexistencePhase = coexistencePhase; self.writeStage = writeStage
        self.readback = readback
    }

    /// A measurement 13 write that did not end accepted, as a failure that
    /// keeps the phase and the native stage. Nil for an accepted write.
    public static func coexistence(phase: NetworkSpikeCoexistencePhaseKind, guardWrite: Bool, write: NetworkSpikeCoexistenceWrite,
                                   stage: NetworkSpikeWriteStage, errnoCode: Int32, readback: NetworkSpikeResourceState) -> Self? {
        let id: NetworkSpikeWorkerErrorID
        var code: Int32? = errnoCode
        switch write {
        case .accepted: return nil
        case .refused(let value): id = .kernelRefused; code = value
        case .foreign: id = .keyOccupied
        case .uncertain: id = .mutationUncertain
        case .unexpectedReadback: id = .unexpectedReadback; code = nil
        case .failed: id = .worker
        }
        return .init(stage: guardWrite ? .coexistenceGuardWrite : .coexistenceRouteWrite, errorID: id, errnoCode: code,
                     coexistencePhase: phase, writeStage: stage, readback: readback)
    }

    private enum CodingKeys: String, CodingKey { case stage, errorID, errnoCode, routeConflict, coexistencePhase, writeStage, readback }
    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let code = try values.decodeIfPresent(Int32.self, forKey: .errnoCode)
        guard code == nil || (1...106).contains(code!) else {
            throw DecodingError.dataCorruptedError(forKey: .errnoCode, in: values, debugDescription: "invalid errno")
        }
        self.init(stage: try values.decode(NetworkSpikeWorkerStage.self, forKey: .stage),
                  errorID: try values.decode(NetworkSpikeWorkerErrorID.self, forKey: .errorID), errnoCode: code,
                  routeConflict: try values.decodeIfPresent(NetworkSpikeRouteConflict.self, forKey: .routeConflict),
                  coexistencePhase: try values.decodeIfPresent(NetworkSpikeCoexistencePhaseKind.self, forKey: .coexistencePhase),
                  writeStage: try values.decodeIfPresent(NetworkSpikeWriteStage.self, forKey: .writeStage),
                  readback: try values.decodeIfPresent(NetworkSpikeResourceState.self, forKey: .readback))
    }
}

/// Per-entry cleanup diagnostics for a case whose cleanup kept a resource.
/// Allowlisted: resource kind, fixture prefix, phase, outcome and, for an
/// unavailable observation, a Darwin errno; never interface names, units,
/// indexes, digests, nonces or store keys.
public struct NetworkSpikeCleanupReport: Encodable, Equatable, Sendable {
    public enum ResourceKind: String, Encodable, Sendable { case tunnel, fakeEthernet, route, store, guardRoute }
    public struct Entry: Encodable, Equatable, Sendable {
        public let sequence: UInt32
        public let resource: ResourceKind
        public let prefix: NetworkSpikeRoutePrefix?
        public let phase: NetworkSpikeMutationPhase
        public let outcome: NetworkSpikeCleanupOutcome
        public let errnoCode: Int32?
    }
    public let schemaVersion = 1
    public let scope = "cleanupResults"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let entries: [Entry]

    /// `manifest` is the one cleanup started from, so phases are those observed.
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod,
                manifest: NetworkSpikeManifest, results: [NetworkSpikeCleanupResult],
                unavailableErrno: (NetworkSpikeResource) -> Int32? = { _ in nil }) {
        self.caseID = caseID; self.method = method
        entries = results.compactMap { result in
            guard let entry = manifest.entries.first(where: { $0.sequence == result.sequence }) else { return nil }
            let kind: ResourceKind, prefix: NetworkSpikeRoutePrefix?
            switch entry.resource {
            case .interface(let value):
                switch value.kind { case .tunnel: kind = .tunnel; case .fakeEthernet: kind = .fakeEthernet }
                prefix = nil
            case .route(let value): kind = .route; prefix = value.prefix
            case .store: kind = .store; prefix = nil
            case .guardRoute: kind = .guardRoute; prefix = nil
            }
            // Same Darwin errno bound as NetworkSpikeWorkerFailure.
            let code = result.outcome == .preservedUnavailable
                ? unavailableErrno(entry.resource).flatMap { (1...106).contains($0) ? $0 : nil } : nil
            return Entry(sequence: result.sequence, resource: kind, prefix: prefix, phase: entry.phase,
                         outcome: result.outcome, errnoCode: code)
        }
    }
}
