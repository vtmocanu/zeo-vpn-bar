#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

enum RootNetworkSpikeFeth {
    static func create(unit: UInt16, channel: RootNetworkSpikeWorkerChannel) throws -> (UInt32, NetworkSpikeInterfaceIdentity) {
        let intent = try NetworkSpikeInterfaceIdentity(kind: .fakeEthernet, unit: unit)
        var created: NetworkSpikeInterfaceIdentity?
        let sequence = try channel.mutate(.interface(intent)) {
            guard zeovpn_lane_feth_clone(UInt32(unit), 1, 0) == 0 else { throw RootNetworkSpikeFailure.worker }
            let index = if_nametoindex(intent.name)
            guard index != 0 else { throw RootNetworkSpikeFailure.worker }
            let identity = try NetworkSpikeInterfaceIdentity(kind: .fakeEthernet, unit: unit, index: index)
            created = identity; return .interface(identity)
        }
        return (sequence, try requireCreated(created))
    }

    private static func requireCreated(_ value: NetworkSpikeInterfaceIdentity?) throws -> NetworkSpikeInterfaceIdentity {
        guard let value else { throw RootNetworkSpikeFailure.worker }; return value
    }

    static func pair(first: NetworkSpikeInterfaceIdentity, second: NetworkSpikeInterfaceIdentity,
                     firstSequence: UInt32, secondSequence: UInt32, channel: RootNetworkSpikeWorkerChannel) throws {
        guard first.kind == .fakeEthernet, second.kind == .fakeEthernet, first.unit != second.unit,
              if_nametoindex(first.name) == first.index, if_nametoindex(second.name) == second.index else { throw RootNetworkSpikeFailure.worker }
        try NetworkSpikeWorkerMessage.pair(firstSequence: firstSequence, secondSequence: secondSequence, first: first, second: second).frame().write(to: 3)
        guard try RootNetworkSpikeWorkerChannel.read(deadline: .now.advanced(by: .seconds(15))) == .paired else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
    }

    /// Parent-owned synchronous tool: it is reaped before any cleanup can
    /// remove interfaces. A dead worker cannot leave an untracked mutator.
    static func performPair(first: NetworkSpikeInterfaceIdentity, second: NetworkSpikeInterfaceIdentity,
                            retain: (LaneChild) -> Void) throws {
        guard first.kind == .fakeEthernet, second.kind == .fakeEthernet, first.unit != second.unit else {
            throw RootNetworkSpikeFailure.worker
        }
            guard if_nametoindex(first.name) == first.index, if_nametoindex(second.name) == second.index else { throw RootNetworkSpikeFailure.worker }
            let pid = zeovpn_lane_spawn_feth_peer(UInt32(first.unit), first.index, UInt32(second.unit), second.index)
            guard pid > 0 else { throw RootNetworkSpikeFailure.worker }
            let process = LaneChild(pid: pid)
            retain(process)
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while try process.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
            let outcome = try process.stop(grace: .seconds(2))
            guard outcome.exitStatus == 0, !outcome.forced else { throw RootNetworkSpikeFailure.worker }
    }

    /// 192.0.2.20 under a /24 (measurement 7) or, for measurement 7b, a /25 mask.
    static func address(_ identity: NetworkSpikeInterfaceIdentity, sequence: UInt32, channel: RootNetworkSpikeWorkerChannel,
                        prefixLength: UInt8 = 24) throws -> Int32 {
        guard prefixLength == 24 || prefixLength == 25 else { throw RootNetworkSpikeFailure.protocolViolation }
        var outcome: Int32 = 0
        try channel.configure(sequence: sequence, resource: .interface(identity)) {
            guard identity.kind == .fakeEthernet, if_nametoindex(identity.name) == identity.index else { throw RootNetworkSpikeFailure.worker }
            let status = prefixLength == 24 ? zeovpn_lane_feth_address(UInt32(identity.unit), identity.index)
                : zeovpn_lane_feth_lan_address(UInt32(identity.unit), identity.index, Int32(prefixLength))
            if status != 0 { outcome = errno }
        }
        // EEXIST may describe the exact kernel collision measurement, even
        // if the address was added. The case checks addresses and routes next.
        return outcome
    }

    /// The four netmask octets of a /24 or /25 fixture LAN prefix.
    static func maskBytes(_ prefixLength: UInt8) -> [UInt8] { [255, 255, 255, prefixLength == 25 ? 128 : 0] }

    static func hasLANAddress(_ identity: NetworkSpikeInterfaceIdentity, prefixLength: UInt8 = 24) throws -> Bool {
        guard identity.kind == .fakeEthernet, if_nametoindex(identity.name) == identity.index else { throw RootNetworkSpikeFailure.worker }
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { throw RootNetworkSpikeFailure.worker }
        defer { if let list { freeifaddrs(list) } }
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard String(cString: entry.pointee.ifa_name) == identity.name,
                  let address = entry.pointee.ifa_addr, let mask = entry.pointee.ifa_netmask,
                  Int32(address.pointee.sa_family) == AF_INET, Int32(mask.pointee.sa_family) == AF_INET else { continue }
            let value = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            let netmask = mask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            if withUnsafeBytes(of: value, { Array($0) }) == [192, 0, 2, 20],
               withUnsafeBytes(of: netmask, { Array($0) }) == maskBytes(prefixLength) { return true }
        }
        return false
    }

    /// Whether 192.0.2.20 is on the interface, and whether under the expected mask.
    static func lanAddressState(_ identity: NetworkSpikeInterfaceIdentity, prefixLength: UInt8 = 24) -> NetworkSpikeLANContext.AddressState {
        guard identity.kind == .fakeEthernet, if_nametoindex(identity.name) == identity.index else { return .unreadable }
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return .unreadable }
        defer { if let list { freeifaddrs(list) } }
        var state = NetworkSpikeLANContext.AddressState.absent
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard String(cString: entry.pointee.ifa_name) == identity.name, let address = entry.pointee.ifa_addr,
                  Int32(address.pointee.sa_family) == AF_INET else { continue }
            let value = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            guard withUnsafeBytes(of: value, { Array($0) }) == [192, 0, 2, 20] else { continue }
            guard let mask = entry.pointee.ifa_netmask else { return .unreadable }
            // Netmasks may be compressed (short sa_len); missing bytes are zero.
            let offset = MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!, length = Int(mask.pointee.sa_len)
            let raw = UnsafeRawPointer(mask)
            let bytes = (0..<4).map { offset + $0 < length ? raw.load(fromByteOffset: offset + $0, as: UInt8.self) : 0 }
            state = bytes == maskBytes(prefixLength) ? .expected : .changed
        }
        return state
    }

    static func observe(_ identity: NetworkSpikeInterfaceIdentity) -> NetworkSpikeResourceState {
        observeDetailed(identity).0
    }
    /// The errno is read before any other call can replace it.
    static func observeDetailed(_ identity: NetworkSpikeInterfaceIdentity) -> (NetworkSpikeResourceState, Int32) {
        errno = 0
        let current = if_nametoindex(identity.name)
        let code = errno
        return (NetworkSpikeInterpretation.interfaceState(index: current, error: code, expected: identity.index), code)
    }
    static func remove(_ identity: NetworkSpikeInterfaceIdentity) -> Bool {
        guard identity.kind == .fakeEthernet, observe(identity) == .matches else { return false }
        return zeovpn_lane_feth_clone(UInt32(identity.unit), 0, identity.index) == 0
    }
}
#endif
