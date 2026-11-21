#if DEBUG
import CryptoKit
import Darwin
import Foundation
import PrivilegedLaneProtocol
import SystemConfiguration

enum RootNetworkSpikeValueDigest {
    static func digest(_ value: Any) throws -> NetworkSpikeDigest {
        guard JSONSerialization.isValidJSONObject(value) else { throw RootNetworkSpikeFailure.unsafeManifest }
        let data = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
        return try NetworkSpikeDigest(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
    }
}

/// One worker-owned store session. Configuration types can only construct
/// own Service DNS/IPv4 entities, with documentation servers and .test names.
final class RootNetworkSpikeStore {
    let nonce: NetworkSpikeNonce
    private var session: SCDynamicStore?

    init(nonce: NetworkSpikeNonce) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        guard let session = SCDynamicStoreCreate(nil, "network-spike-store" as CFString, nil, nil) else {
            throw RootNetworkSpikeFailure.worker
        }
        self.nonce = nonce; self.session = session
    }
    func close() { session = nil }

    func add(slot: UInt8, value: NetworkSpikeStoreValue, channel: RootNetworkSpikeWorkerChannel) throws -> (UInt32, NetworkSpikeStoreIdentity) {
        guard let session, channel.nonce == nonce else { throw RootNetworkSpikeFailure.worker }
        let body = try value.dictionary(nonce: nonce, slot: slot)
        let identity = try NetworkSpikeStoreIdentity(slot: slot, entity: value.entity, valueDigest: RootNetworkSpikeValueDigest.digest(body))
        guard Self.observe(nonce: nonce, identity: identity, session: session) == .absent else { throw RootNetworkSpikeFailure.baseline }
        let sequence = try channel.mutate(.store(identity)) {
            guard SCDynamicStoreAddTemporaryValue(session, identity.key(nonce: self.nonce) as CFString, body as CFDictionary),
                  Self.observe(nonce: self.nonce, identity: identity, session: session) == .matches else { throw RootNetworkSpikeFailure.worker }
            return .store(identity)
        }
        return (sequence, identity)
    }

    func replace(previous: UInt32, old: NetworkSpikeStoreIdentity, value: NetworkSpikeStoreValue,
                 channel: RootNetworkSpikeWorkerChannel) throws -> (UInt32, NetworkSpikeStoreIdentity) {
        guard let session, channel.nonce == nonce, old.entity == value.entity,
              Self.observe(nonce: nonce, identity: old, session: session) == .matches else { throw RootNetworkSpikeFailure.worker }
        let body = try value.dictionary(nonce: nonce, slot: old.slot)
        let identity = try NetworkSpikeStoreIdentity(slot: old.slot, entity: value.entity, valueDigest: RootNetworkSpikeValueDigest.digest(body))
        let sequence = try channel.mutate(.store(identity), replacing: previous) {
            guard Self.observe(nonce: self.nonce, identity: old, session: session) == .matches,
                  SCDynamicStoreSetValue(session, identity.key(nonce: self.nonce) as CFString, body as CFDictionary),
                  Self.observe(nonce: self.nonce, identity: identity, session: session) == .matches else { throw RootNetworkSpikeFailure.worker }
            return .store(identity)
        }
        return (sequence, identity)
    }

    func remove(sequence: UInt32, identity: NetworkSpikeStoreIdentity, channel: RootNetworkSpikeWorkerChannel) throws {
        guard let session, channel.nonce == nonce else { throw RootNetworkSpikeFailure.worker }
        try channel.remove(sequence: sequence, resource: .store(identity)) {
            guard Self.remove(nonce: nonce, identity: identity, session: session),
                  Self.observe(nonce: nonce, identity: identity, session: session) == .absent else { throw RootNetworkSpikeFailure.worker }
        }
    }

    static func observe(nonce: NetworkSpikeNonce, identity: NetworkSpikeStoreIdentity, session: SCDynamicStore) -> NetworkSpikeResourceState {
        guard let value = SCDynamicStoreCopyValue(session, identity.key(nonce: nonce) as CFString) else {
            return SCError() == kSCStatusNoKey ? .absent : .unavailable
        }
        guard let digest = try? RootNetworkSpikeValueDigest.digest(value) else { return .unavailable }
        return digest == identity.valueDigest ? .matches : .changed
    }

    static func remove(nonce: NetworkSpikeNonce, identity: NetworkSpikeStoreIdentity, session: SCDynamicStore) -> Bool {
        guard getuid() == 0, geteuid() == 0, observe(nonce: nonce, identity: identity, session: session) == .matches else { return false }
        return SCDynamicStoreRemoveValue(session, identity.key(nonce: nonce) as CFString)
    }
}
#endif
