import Darwin
import Foundation
import RunnerTrust

/// Where a bundled runner is, relative to the helper executable: the
/// helper is `Contents/Resources/<helper>` and the runner
/// `Contents/Helpers/<runner>` in the same bundle.
enum BundledRunnerLocation {
    static func runner(_ kind: RunnerKind = .openConnect, forHelperAt helperPath: String) -> String? {
        var parts = helperPath.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard helperPath.hasPrefix("/"), parts.count >= 4,
              parts[parts.count - 2] == "Resources", parts[parts.count - 3] == "Contents",
              !parts.contains("."), !parts.contains("..")
        else {
            return nil
        }
        parts.removeLast(2)
        return (parts + ["Helpers", kind.identifier]).joined(separator: "/")
    }

    /// The running helper's own executable, from the kernel.
    static func currentHelperExecutable() -> String? {
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath(getpid(), &path, UInt32(path.count))
        guard length > 0 else { return nil }
        return String(decoding: path.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

extension EngineEnvironment {
    /// The root helper's seams. Without a bundled runner of a kind beside the
    /// helper, staging it fails and every start of it ends with
    /// `runnerUntrusted`.
    static func production(runnerSource: String? = nil) -> EngineEnvironment {
        let helper = BundledRunnerLocation.currentHelperExecutable()
        func stager(_ kind: RunnerKind, source: String? = nil) -> RunnerStager {
            RunnerStager(
                kind: kind, source: source ?? helper.flatMap { BundledRunnerLocation.runner(kind, forHelperAt: $0) } ?? "",
                directory: RunnerStager.productionDirectory(for: kind), owner: 0, group: 0)
        }
        var environment = EngineEnvironment(
            staging: stager(.openConnect, source: runnerSource),
            interfaces: POSIXTunnelInterfaces(),
            addresses: POSIXInterfaceAddressTable(),
            directory: POSIXEngineIdentityDirectory(),
            processes: POSIXEngineProcesses(),
            channels: SocketTunnelChannels(),
            scheduler: ThreadEngineScheduler()
        )
        // In every build, also one without OpenVPN: after a way back from a
        // build that has it, the recovery at the start ends a left-over runner
        // of that build and empties its folder.
        environment.openVPNStaging = stager(.openVPN)
        environment.interfacePresence = POSIXInterfacePresenceObserver()
        environment.networkServices = SystemNetworkServiceReader()
        #if ZEOVPN_ROUTE_SLICE
        // Any other build keeps the unavailable defaults: it cannot read or
        // change a route or a resolver, whatever calls them.
        environment.routes = POSIXRouteTable()
        environment.networkSnapshot = SystemNetworkSnapshotReader()
        // M3 D2a: real cleanup seams. Nothing publishes or installs a guard
        // yet, so they act only on recorded state: a resolver key is pruned
        // on proven absence, an applied guard removed on an exact match.
        environment.resolverStore = { () -> any ResolverStoreSession in
            if let session = SystemResolverStoreSession() { return session }
            return UnavailableResolverStoreSession()
        }
        environment.guardTable = SystemResolverGuardTable()
        #endif
        return environment
    }
}
