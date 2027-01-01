import Darwin
import Foundation

// Reporting to a closed pipe must not bypass owned-resource cleanup.
signal(SIGPIPE, SIG_IGN)

#if DEBUG
import RunnerTrust
import PrivilegedIPC
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore
@testable import OpenConnectEngine

enum LaneRole: String {
    case rootCases = "--root-cases"
    case live = "--live"
    case authAgent = "--auth-agent"
    case isolationProbe = "--isolation-probe"
    case survivor = "--survivor"
    case selfTest = "--self-test"
    case helperKillDriver = "--helper-kill-driver"
    case networkSpike = "--network-spike"
    case networkSpikePlan = "--network-spike-plan"
    case networkSpikePromptControl = "--network-spike-prompt-control"
    case networkSpikeProgressControl = "--network-spike-progress-control"
    case networkSpikeVerify = "--network-spike-verify"
    case networkSpikeCleanup = "--network-spike-cleanup"
    case networkSpikeWorker = "--network-spike-worker"
    case networkSpikeClient = "--network-spike-client"
    case boundCheckClient = "--bound-check-client"
    case liveTemplate = "--live-template"
    case liveAgent = "--live-agent"
    case publicPin = "--public-pin"
    case routeStability = "--route-stability-probe"
    /// The cases with routes and names.
    case routeSliceCases = "--route-slice-cases"

    var requiresRoot: Bool { self == .rootCases || self == .live || self == .helperKillDriver || self == .networkSpikeWorker || self == .networkSpike || self == .networkSpikeVerify || self == .networkSpikeCleanup || self == .routeSliceCases }
}

enum GuardFailure: String, Error {
    case rootRequired, desktopRequired, invokingIdentity, executableUnsafe, buildProductMissing, signalHandlers
    case backgroundTerminal, terminalOwnership
}

struct InvokingIdentity {
    let uid: UInt32
    let gid: UInt32

    static func validate(
        uidText: String?, gidText: String?,
        lookup: (UInt32, UInt32) -> Bool
    ) throws -> InvokingIdentity {
        guard let uidText, let gidText,
              !uidText.isEmpty, !gidText.isEmpty,
              uidText.utf8.allSatisfy({ (48...57).contains($0) }),
              gidText.utf8.allSatisfy({ (48...57).contains($0) }),
              let uid = UInt32(uidText), let gid = UInt32(gidText),
              uid >= 500, !(34_000...34_127).contains(uid), gid != 0,
              lookup(uid, gid) else { throw GuardFailure.invokingIdentity }
        return InvokingIdentity(uid: uid, gid: gid)
    }

    static func accountMatches(uid: UInt32, gid: UInt32) -> Bool {
        var account = passwd()
        var accountResult: UnsafeMutablePointer<passwd>?
        var group = Darwin.group()
        var groupResult: UnsafeMutablePointer<Darwin.group>?
        var accountBuffer = [CChar](repeating: 0, count: 65_536)
        var groupBuffer = [CChar](repeating: 0, count: 65_536)
        return accountBuffer.withUnsafeMutableBufferPointer { buffer in
            guard getpwuid_r(uid, &account, buffer.baseAddress!, buffer.count, &accountResult) == 0,
                  accountResult != nil, account.pw_uid == uid, account.pw_gid == gid else { return false }
            return groupBuffer.withUnsafeMutableBufferPointer { groupStorage in
                getgrgid_r(gid, &group, groupStorage.baseAddress!, groupStorage.count, &groupResult) == 0
                    && groupResult != nil && group.gr_gid == gid
            }
        }
    }
}

func validateRole(_ role: LaneRole, euid: UInt32) throws {
    if role.requiresRoot {
        guard euid == 0 else { throw GuardFailure.rootRequired }
    } else {
        guard euid != 0 else { throw GuardFailure.desktopRequired }
    }
}

func validateExecutable(owner: UInt32, mode: mode_t, invokingUID: UInt32) throws {
    guard owner == 0 || owner == invokingUID,
          mode & S_IFMT == S_IFREG, mode & 0o022 == 0,
          mode & 0o111 != 0 else { throw GuardFailure.executableUnsafe }
}

func executableIsSafe(for uid: UInt32) throws {
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw GuardFailure.executableUnsafe }
    var info = stat()
    guard lstat(path, &info) == 0 else { throw GuardFailure.executableUnsafe }
    try validateExecutable(owner: info.st_uid, mode: info.st_mode, invokingUID: uid)
}

struct LaneRecord: Encodable {
    let caseID: String
    let status: String
    let reason: String
}

func report(_ caseID: String, _ status: String, _ reason: String) {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    // Only fixed identifiers or closed enum values are passed into the report.
    if let bytes = try? encoder.encode(LaneRecord(caseID: caseID, status: status, reason: reason)) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

/// A lane error whose label is a fixed `Type.case` with no payload.
protocol LaneReportableFailure: Error { var laneLabel: String { get } }
extension LaneReportableFailure where Self: RawRepresentable, Self.RawValue == String {
    var laneLabel: String { "\(Self.self).\(rawValue)" }
}
extension GuardFailure: LaneReportableFailure {}
extension RootDNSFailure: LaneReportableFailure {}
extension RootJourneyFailure: LaneReportableFailure {}
extension RootResourceFailure: LaneReportableFailure {}
extension RootProbeFailure: LaneReportableFailure {}
extension LaneFileFailure: LaneReportableFailure {}
extension RootSweepFailure: LaneReportableFailure {}
extension AgentReadinessFailure: LaneReportableFailure {}
extension KernelInterfaceFailure: LaneReportableFailure {}
extension LiveConfigurationFailure: LaneReportableFailure {}
extension LiveTerminalFailure: LaneReportableFailure {}
extension RootPreflightFailure: LaneReportableFailure {}
extension ScopedRouteFailure: LaneReportableFailure {}
extension LaneChildError: LaneReportableFailure {}
extension PublicPinFailure: LaneReportableFailure {}
extension InterfaceCaseFailure: LaneReportableFailure {}
extension RootRunFailure: LaneReportableFailure {}
extension HelperKillFailure: LaneReportableFailure {}
extension RouteSliceMultiFailure: LaneReportableFailure {}
extension RouteSliceCaseFailure: LaneReportableFailure {}

/// An explicit allowlist: lane failures by their fixed case, known external
/// errors mapped case by case with payloads dropped or reduced to a closed
/// name, and a literal fallback. No reflection or error description is used.
func laneFailureLabel(_ error: any Error) -> String {
    if let known = error as? any LaneReportableFailure { return known.laneLabel }
    switch error {
    case let failure as LaneMessageError:
        switch failure {
        case .malformedHeader: return "LaneMessageError.malformedHeader"
        case .unknownKind: return "LaneMessageError.unknownKind"
        case .oversized: return "LaneMessageError.oversized"
        case .truncated: return "LaneMessageError.truncated"
        case .trailingBytes: return "LaneMessageError.trailingBytes"
        case .ioFailure: return "LaneMessageError.ioFailure"
        }
    case let failure as TunnelInterfaceError:
        switch failure {
        case .unitBusy: return "TunnelInterfaceError.unitBusy"
        case .unexpectedName: return "TunnelInterfaceError.unexpectedName"
        case .failed(let code): return "TunnelInterfaceError.failed-" + RootScopedRoute.errnoName(code)
        }
    case let failure as RunnerVerificationFailure:
        switch failure {
        case .identityNotInstalled: return "RunnerVerificationFailure.identityNotInstalled"
        case .teamIDMissing: return "RunnerVerificationFailure.teamIDMissing"
        case .requirementInvalid: return "RunnerVerificationFailure.requirementInvalid"
        case .codeInvalid: return "RunnerVerificationFailure.codeInvalid"
        case .hardenedRuntimeMissing: return "RunnerVerificationFailure.hardenedRuntimeMissing"
        case .entitlementsPresent: return "RunnerVerificationFailure.entitlementsPresent"
        case .processUnavailable: return "RunnerVerificationFailure.processUnavailable"
        }
    case let failure as NetworkSpikeOwnershipError:
        switch failure {
        case .digest: return "NetworkSpikeOwnershipError.digest"
        case .interface: return "NetworkSpikeOwnershipError.interface"
        case .route: return "NetworkSpikeOwnershipError.route"
        case .storeSlot: return "NetworkSpikeOwnershipError.storeSlot"
        case .schema: return "NetworkSpikeOwnershipError.schema"
        case .bounds: return "NetworkSpikeOwnershipError.bounds"
        case .sequence: return "NetworkSpikeOwnershipError.sequence"
        case .baseline: return "NetworkSpikeOwnershipError.baseline"
        case .transition: return "NetworkSpikeOwnershipError.transition"
        case .duplicate: return "NetworkSpikeOwnershipError.duplicate"
        case .targetChanged: return "NetworkSpikeOwnershipError.targetChanged"
        }
    case is DecodingError: return "DecodingError"
    case is EncodingError: return "EncodingError"
    case is CocoaError: return "CocoaError"
    case is POSIXError: return "POSIXError"
    default: return "unexpected-error"
    }
}

func failureLabelControls() throws {
    struct Hidden: Error, CustomStringConvertible, CustomReflectable {
        let secret = "sentinel-secret"
        var description: String { secret }
        var customMirror: Mirror { Mirror(self, children: [], displayStyle: .enum) }
    }
    enum CarriesValue: Error, CustomStringConvertible { case value(String); var description: String { "sentinel-description" } }
    let labels = [
        laneFailureLabel(RootPreflightFailure.processInspection), laneFailureLabel(GuardFailure.rootRequired),
        laneFailureLabel(LaneMessageError.truncated), laneFailureLabel(TunnelInterfaceError.failed(errno: EEXIST)),
        laneFailureLabel(CarriesValue.value("sentinel-payload")), laneFailureLabel(Hidden()),
        laneFailureLabel(RunnerVerificationFailure.identityNotInstalled), laneFailureLabel(RunnerVerificationFailure.codeInvalid(status: -67_050)),
        laneFailureLabel(NetworkSpikeOwnershipError.targetChanged),
    ]
    guard labels == ["RootPreflightFailure.processInspection", "GuardFailure.rootRequired", "LaneMessageError.truncated",
                     "TunnelInterfaceError.failed-errno-EEXIST", "unexpected-error", "unexpected-error",
                     "RunnerVerificationFailure.identityNotInstalled", "RunnerVerificationFailure.codeInvalid",
                     "NetworkSpikeOwnershipError.targetChanged"],
          !labels.contains(where: { $0.contains("67050") || $0.contains("-67") }),
          !labels.contains(where: { $0.contains("sentinel") }) else { throw LaneMessageError.ioFailure }
}

enum LaneReportWriteResult { case written, closed, failed }
func writeLaneReport(_ bytes: Data, to descriptor: Int32) -> LaneReportWriteResult {
    bytes.withUnsafeBytes { body in
        var offset = 0
        while offset < body.count {
            let count = Darwin.write(descriptor, body.baseAddress!.advanced(by: offset), body.count - offset)
            if count < 0 && errno == EINTR { continue }
            if count < 0 && errno == EPIPE { return .closed }
            guard count > 0 else { return .failed }
            offset += count
        }
        return .written
    }
}

func reportControls() throws {
    var descriptors: [Int32] = [-1, -1]
    guard pipe(&descriptors) == 0 else { throw LaneMessageError.ioFailure }
    defer { descriptors.forEach { if $0 >= 0 { Darwin.close($0) } } }
    let body = Data("fixed-report-control\n".utf8)
    guard writeLaneReport(body, to: descriptors[1]) == .written else { throw LaneMessageError.ioFailure }
    var received = [UInt8](repeating: 0, count: body.count)
    guard Darwin.read(descriptors[0], &received, received.count) == body.count, Data(received) == body else { throw LaneMessageError.ioFailure }
    Darwin.close(descriptors[0]); descriptors[0] = -1
    guard writeLaneReport(body, to: descriptors[1]) == .closed,
          writeLaneReport(body, to: -1) == .failed else { throw LaneMessageError.ioFailure }
}

func disableLaneCoreDumps() throws {
    var limit = rlimit(rlim_cur: 0, rlim_max: 0)
    guard setrlimit(RLIMIT_CORE, &limit) == 0, getrlimit(RLIMIT_CORE, &limit) == 0,
          limit.rlim_cur == 0, limit.rlim_max == 0 else { throw LaneMessageError.ioFailure }
}

func framingCapControls() throws {
    func agrees(_ cap: Int) -> Bool { cap == PrivilegedIPCWireContract.maximumFrameBytes }
    guard agrees(LaneFramingContract.maximumHelperFrameBytes),
          LaneMessageKind.helperRequest.maximumBytes == LaneFramingContract.maximumHelperFrameBytes,
          LaneMessageKind.helperReply.maximumBytes == LaneFramingContract.maximumHelperFrameBytes else {
        throw LaneMessageError.oversized
    }
}

func selfTest() async throws {
    func control(_ name: String, _ operation: () async throws -> Void) async throws {
        do { try await operation() }
        catch {
            report(name, "fail", "control-failed")
            throw error
        }
    }
    try await control("framing-controls") { try LaneMessage.selfTest() }
    try await control("route-slice-lane-controls") { try RouteSliceLaneControls.selfTest() }
    try await control("framing-cap-controls") { try framingCapControls() }
    try await control("root-cleanup-history-controls") { try RootCleanupHistory.selfTest() }
    try await control("report-controls") { try reportControls() }
    try await control("failure-label-controls") { try failureLabelControls() }
    try await control("network-worker-failure-controls") { try networkSpikeWorkerFailureControls() }
    try await control("network-lookup-parent-controls") { try networkSpikeDesktopParentControls() }
    try await control("network-lookup-departure-controls") { try networkSpikeLookupClientDepartureControls() }
    try await control("network-lookup-session-exit-controls") { try networkSpikeLookupSessionExitControls() }
    try await control("network-route-conflict-controls") { try networkSpikeRouteConflictControls() }
    try await control("network-lan-removal-controls") { try networkSpikeLANRemovalControls() }
    try await control("network-lan-collision-controls") { try networkSpikeLANCollisionControls() }
    try await control("failure-cause-controls") { try LaneFailureCause.selfTest() }
    try await control("agent-failure-controls") { try LaneAgentFailure.selfTest() }
    try await control("host-route-report-controls") { try hostRouteReportControls() }
    try await control("core-limit-controls") { try disableLaneCoreDumps() }
    try await control("signal-handler-controls") { try LaneSignalHandlers.selfTest() }
    try await control("network-read-process-controls") {
        _ = try NetworkSpikeBuild(RootNetworkSpikeRead.output("/usr/bin/sw_vers", ["-buildVersion"]).trimmingCharacters(in: .whitespacesAndNewlines))
    }
    try await control("installed-products-controls") { try RootInstalledProducts.selfTest() }
    try await control("fixture-exec-controls") { try desktopFixtureControl() }
    try await control("relay-controls") { try await relayControls() }
    try await control("root-relay-controls") { try await rootRelayControls() }
    try await control("agent-exec-controls") { try authAgentControls() }
    try await control("agent-ready-controls") { try readinessControls() }
    try await control("preflight-controls") { try RootPreflight.selfTest() }
    try await control("route-parser-controls") { try LaneRoutes.selfTest() }
    try await control("route-delta-controls") { try LaneRoutes.deltaControls() }
    try await control("own-route-rows-controls") { try LaneRoutes.oursControls() }
    try await control("root-cases-clean-up-controls") { try rootCasesCleanUpControls() }
    try await control("ipv6-attach-controls") { try LaneRoutes.attachControls() }
    try await control("only-host-rows-controls") { try LaneRoutes.onlyHostRowsControls() }
    try await control("network-seam-controls") { try RootRuntimeEnvironment.selfTest() }
    try await control("neighbour-controls") { try LaneRoutes.neighbourControls() }
    try await control("own-address-controls") { try LaneRoutes.ownAddressControls() }
    try await control("reject-flag-controls") { try LaneRoutes.rejectFlagControls() }
    try await control("agent-setup-controls") { try AuthAgentSetup.selfTest() }
    try await control("agent-status-sampler-controls") { try await AgentStatusSampler.selfTest() }
    try await control("status-sample-log-controls") { try RouteSliceStatusSampleLog.selfTest() }
    try await control("relay-exchange-controls") { try RelayExchange.selfTest() }
    try await control("fixture-receipt-controls") { try FixtureReceiptLog.selfTest() }
    try await control("gateway-setup-controls") { try RootGatewayReady.selfTest() }
    try await control("kernel-interface-controls") { try KernelInterfaceSnapshot.selfTest() }
    try await control("desktop-route-probe-controls") { try desktopRouteProbeControls() }
    try await control("scoped-route-controls") { try RootScopedRoute.selfTest() }
    try await control("certificate-relay-controls") { try certificateRelayControls() }
    try await control("root-driver-controls") { try rootDriverControls() }
    try await control("live-configuration-controls") { try LiveConfiguration.selfTest() }
    try await control("live-terminal-controls") { try LiveTerminal.selfTest() }
    try await control("live-report-controls") { try LiveSlotReport.selfTest() }
    try await control("file-controls") { try fileControls() }
    try await control("survivor-controls") { try survivorControls() }
    var isolation = zeovpn_lane_isolation_report()
    guard zeovpn_lane_probe_isolation(getpid(), &isolation) == -1, errno == EINVAL else {
        throw LaneMessageError.ioFailure
    }
    func refuses(_ expected: GuardFailure, _ operation: () throws -> Void) throws {
        do { try operation(); throw GuardFailure.buildProductMissing }
        catch let failure as GuardFailure {
            guard failure == expected else { throw failure }
        }
    }
    try validateRole(.rootCases, euid: 0)
    try validateRole(.authAgent, euid: 501)
    try refuses(.rootRequired) { try RootPreflight.check() }
    try refuses(.rootRequired) { _ = try RootLaneLock() }
    try refuses(.rootRequired) { _ = try RootResources() }
    try refuses(.rootRequired) { _ = try RootNetworkSpikeWorkerChannel() }
    try refuses(.rootRequired) {
        _ = try RootNetworkSpikeManifestFile(nonce: NetworkSpikeNonce(hex: "0123456789abcdef"), create: true)
    }
    guard zeovpn_lane_spawn_root_network_spike("/fixture/lane", -1) == -1, errno == EPERM else {
        throw LaneMessageError.ioFailure
    }
    try refuses(.rootRequired) { _ = try RootLaneFiles(identity: InvokingIdentity(uid: getuid(), gid: getgid())) }
    try refuses(.rootRequired) { try rootInterfaceCases(owner: nil) }
    do {
        try await runRootCases(invoking: InvokingIdentity(uid: getuid(), gid: getgid()), runner: URL(fileURLWithPath: "/fixture/runner"), cancellation: LaneCancellation())
        throw GuardFailure.buildProductMissing
    } catch GuardFailure.rootRequired {}
    for role in [LaneRole.rootCases, .live, .helperKillDriver, .networkSpikeWorker, .networkSpike, .networkSpikeVerify, .networkSpikeCleanup, .routeSliceCases] {
        try refuses(.rootRequired) { try validateRole(role, euid: 501) }
    }
    for role in [LaneRole.authAgent, .selfTest, .isolationProbe, .survivor, .networkSpikePlan, .networkSpikePromptControl, .networkSpikeProgressControl] {
        try refuses(.desktopRequired) { try validateRole(role, euid: 0) }
    }
    let accepts: (UInt32, UInt32) -> Bool = { $0 == 501 && $1 == 20 }
    _ = try InvokingIdentity.validate(uidText: "501", gidText: "20", lookup: accepts)
    let pairs: [(String?, String?)] = [(nil, "20"), ("501", nil), ("", "20"), ("0", "20"),
        ("-1", "20"), ("501", "0"), ("34000", "20"), ("501", "21"), ("501x", "20")]
    for pair in pairs {
        try refuses(.invokingIdentity) {
            _ = try InvokingIdentity.validate(uidText: pair.0, gidText: pair.1, lookup: accepts)
        }
    }
    try validateExecutable(owner: 501, mode: S_IFREG | 0o755, invokingUID: 501)
    try validateExecutable(owner: 0, mode: S_IFREG | 0o555, invokingUID: 501)
    let unsafeModes: [(UInt32, mode_t)] = [(502, S_IFREG | 0o755), (501, S_IFREG | 0o775),
        (501, S_IFREG | 0o757), (501, S_IFLNK | 0o755), (501, S_IFREG | 0o644)]
    for unsafe in unsafeModes {
        try refuses(.executableUnsafe) {
            try validateExecutable(owner: unsafe.0, mode: unsafe.1, invokingUID: 501)
        }
    }
    // Actual executable linkage control, without invoking privileged seams.
    withExtendedLifetime((EngineSupervisor(environment: .unavailable), AuthRunnerLauncher())) {}
    report("self-test", "pass", "framing-relay-child-preflight-controls")
}

/// Exercise the fixed-role native exec and malformed-frame refusal as the
/// current desktop identity. This cannot prove the root privilege drop.
func desktopFixtureControl() throws {
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw GuardFailure.buildProductMissing }
    let ownPath = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    let sibling = URL(fileURLWithPath: ownPath).deletingLastPathComponent()
        .appendingPathComponent("ZeoVPNPrivilegedGatewayFixture")
    guard FileManager.default.isExecutableFile(atPath: sibling.path) else { throw GuardFailure.buildProductMissing }
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
    defer { pair.forEach { Darwin.close($0) } }
    try LaneMessage.configureSocket(pair[0])
    try LaneMessage.configureSocket(pair[1])
    let rejected = sibling.path.withCString { zeovpn_lane_spawn_desktop_fixture($0, 0, 0, pair[1]) }
    guard rejected == -1, errno == EINVAL else { throw LaneMessageError.ioFailure }
    let child = sibling.path.withCString { zeovpn_lane_spawn_desktop_fixture($0, getuid(), getgid(), pair[1]) }
    guard child > 0 else { throw LaneMessageError.ioFailure }
    var reaped = false
    defer {
        if !reaped {
            _ = Darwin.kill(child, SIGKILL)
            var status: Int32 = 0
            while waitpid(child, &status, 0) < 0 && errno == EINTR {}
        }
    }
    let invalid = Data([1, 255, 0, 0, 0, 0])
    guard invalid.withUnsafeBytes({ Darwin.write(pair[0], $0.baseAddress, $0.count) }) == invalid.count else {
        throw LaneMessageError.ioFailure
    }
    let deadline = ContinuousClock.now.advanced(by: .seconds(15))
    var status: Int32 = 0
    while ContinuousClock.now < deadline {
        let result = waitpid(child, &status, WNOHANG)
        if result == child {
            reaped = true
            guard (status & 0x7F) == 0, ((status >> 8) & 0xFF) == 70 else { throw LaneMessageError.ioFailure }
            return
        }
        guard result == 0 || errno == EINTR else { throw LaneMessageError.ioFailure }
        Thread.sleep(forTimeInterval: 0.01)
    }
    throw LaneMessageError.ioFailure
}

struct IsolationObservation: Codable {
    let uid: UInt32
    let effectiveUID: UInt32
    let gid: UInt32
    let effectiveGID: UInt32
    let group: UInt32
    let groupCount: Int32
    let processLimit: UInt64
    let coreLimit: UInt64
    let fileSizeLimit: UInt64
    let regainRootErrno: Int32
    let forkErrno: Int32
    let siblingSignalErrno: Int32
}

func runIsolationProbe() throws {
    guard (34_000...34_127).contains(getuid()), geteuid() == getuid() else { throw GuardFailure.invokingIdentity }
    try LaneMessage.configureSocket(3)
    let request = try LaneMessage.read(from: 3)
    guard request.kind == .setup,
          let fields = try JSONSerialization.jsonObject(with: request.body) as? [String: Any],
          Set(fields.keys) == ["sibling"], let sibling = fields["sibling"] as? NSNumber,
          CFGetTypeID(sibling) != CFBooleanGetTypeID(),
          sibling.doubleValue == Double(sibling.int32Value), sibling.int32Value > 0 else {
        throw LaneMessageError.malformedHeader
    }
    var measured = zeovpn_lane_isolation_report()
    guard zeovpn_lane_probe_isolation(sibling.int32Value, &measured) == 0 else { throw LaneMessageError.ioFailure }
    let result = IsolationObservation(uid: measured.uid, effectiveUID: measured.effective_uid,
        gid: measured.gid, effectiveGID: measured.effective_gid, group: measured.group,
        groupCount: measured.group_count, processLimit: measured.process_limit,
        coreLimit: measured.core_limit, fileSizeLimit: measured.file_size_limit,
        regainRootErrno: measured.regain_root_errno, forkErrno: measured.fork_errno,
        siblingSignalErrno: measured.sibling_signal_errno)
    try LaneMessage(kind: .progress, body: JSONEncoder().encode(result)).write(to: 3)
}

var installedProducts: RootInstalledProducts?
var rootCancellation: RootCancellationScope?
@MainActor func finishLane(_ status: Int32) -> Never {
    var result = status
    if let installedProducts {
        do { try installedProducts.cleanUp() }
        catch { report("installed-products", "fail", "root-owned-bin-cleanup-failed"); result = 70 }
    }
    rootCancellation?.close()
    exit(result)
}

do {
    guard CommandLine.arguments.count >= 2,
          let role = LaneRole(rawValue: CommandLine.arguments[1]) else {
        report("entry", "fail", "invalid-role"); exit(64)
    }
    var spikeSelection: NetworkSpikeBatchSelection?
    if role == .networkSpike || role == .networkSpikePlan {
        do { spikeSelection = try NetworkSpikeBatchSelection(arguments: Array(CommandLine.arguments.dropFirst(2))) }
        catch { report("entry", "fail", "invalid-network-spike-selection"); exit(64) }
    }
    // Measurement 18's opt-in batch, its arguments checked before the role's root guard.
    var selection: RouteSliceOptIn?
    // The private quiescence policy arrives on standard input from the
    // unprivileged launcher (`--quiescence-policy-stdin`); without it the
    // policy is empty and any active content filter blocks. The launcher
    // first validates the same bytes without root (`--quiescence-policy-check`).
    var policyOnStdin = false
    if role == .routeSliceCases && (CommandLine.arguments.count == 3 || CommandLine.arguments.count == 4) {
        let readiness = RouteSliceReadinessEntry.parse(CommandLine.arguments[2])
        // The DNS pilot's batches take no quiescence policy.
        if CommandLine.arguments.count == 3, let batch = RouteSlicePilotBatch(rawValue: CommandLine.arguments[2]) { selection = .pilot(batch) }
        else if let readiness { selection = .readiness(readiness) }
        else if CommandLine.arguments[2] == "network-bound-check" { selection = .boundCheck }
        else if CommandLine.arguments[2] == "network-website-check" { selection = .websiteCheck }
        // It sends nothing, so it takes no quiescence policy.
        else if CommandLine.arguments.count == 3, CommandLine.arguments[2] == "network-leave-out" { selection = .leaveOut }
        else if CommandLine.arguments.count == 3, CommandLine.arguments[2] == "network-local-range" { selection = .localRange }
        else if CommandLine.arguments.count == 3, CommandLine.arguments[2] == "network-router-change" { selection = .routerChange }
        else if CommandLine.arguments.count == 3, CommandLine.arguments[2] == "network-removal-refused" { selection = .refusedRemoval }
        else if CommandLine.arguments.count == 3, CommandLine.arguments[2] == "network-silent-vpn" { selection = .silentVPN }
        else if CommandLine.arguments.count == 3, CommandLine.arguments[2] == "network-silent-dns" { selection = .silentDNS }
        else if CommandLine.arguments.count == 3, CommandLine.arguments[2] == "names-while-connected" { selection = .namesWhileConnected }
        else if CommandLine.arguments.count == 3, CommandLine.arguments[2] == "names-approved" { selection = .namesApproved }
        else { report("entry", "fail", "invalid-arguments"); exit(64) }
        if CommandLine.arguments.count == 4 {
            switch CommandLine.arguments[3] {
            case "--quiescence-policy-stdin": policyOnStdin = true
            case "--quiescence-policy-check":
                guard geteuid() != 0 else { report("quiescence-policy", "fail", "desktopRequired"); exit(77) }
                guard RouteSliceQuiescence.readPolicy(from: 0) != nil else { report("quiescence-policy", "fail", "quiescence-policy-unreadable"); exit(65) }
                report("quiescence-policy", "pass", "valid"); exit(0)
            case "--quiescence-preview":
                // The same check as the desktop user, its reasons printed for
                // the person: other users' port 53 sockets need root, so a
                // clean preview is no pass.
                guard geteuid() != 0 else { report("quiescence-preview", "fail", "desktopRequired"); exit(77) }
                guard let policy = RouteSliceQuiescence.readPolicy(from: 0) else {
                    report("quiescence-preview", "fail", "quiescence-policy-unreadable"); exit(65)
                }
                let reasons = RouteSliceQuiescence.preview(policy)
                for reason in reasons { print("blocks: \(reason)") }
                report("quiescence-preview", reasons.isEmpty ? "pass" : "fail", reasons.isEmpty ? "nothing-seen-sockets-not-read" : "blocked")
                exit(reasons.isEmpty ? 0 : 1)
            default: report("entry", "fail", "invalid-arguments"); exit(64)
            }
        }
    }
    try validateRole(role, euid: geteuid())
    if role == .networkSpikePlan {
        guard let spikeSelection else { exit(64) }
        try networkSpikePrint(spikeSelection.record); exit(0)
    }
    if role == .networkSpikeProgressControl {
        guard CommandLine.arguments.count == 2 else { exit(64) }
        try networkSpikeProgressControl(); exit(0)
    }
    if role == .networkSpikePromptControl {
        guard CommandLine.arguments.count == 3 else { exit(64) }
        let scenario = CommandLine.arguments[2]
        guard ["interactive", "cancelled", "acknowledged"].contains(scenario) else { exit(64) }
        let cancellation = LaneCancellation()
        if scenario == "cancelled" { cancellation.request() }
        let arguments = scenario == "acknowledged" ? ["--batches", "store-lifetime,detach", "--online-preflight-confirmed"] : []
        try networkSpikePreflight(selection: .init(arguments: arguments), cancellation: cancellation)
        report("network-spike-prompt-control", "pass", "preflight-returned"); exit(0)
    }
    if role == .routeStability {
        guard CommandLine.arguments.count == 2 else { exit(64) }
        try routeStabilityProbe(); exit(0)
    }
    if role.requiresRoot { try disableLaneCoreDumps() }
    if role == .helperKillDriver { try runRootHelperDriver(); exit(0) }
    if role == .networkSpikeWorker { try runRootNetworkSpikeWorker(); exit(0) }
    if role == .networkSpikeClient { try runNetworkSpikeLookupClient(); exit(0) }
    if role == .boundCheckClient { try await runBoundCheckClient(); exit(0) }
    if role == .liveTemplate {
        guard CommandLine.arguments.count == 3 else { throw LiveConfigurationFailure.location }
        try LiveConfiguration.writeTemplate(CommandLine.arguments[2])
        report("live-template", "pass", "private-outside-repository-template-created"); exit(0)
    }
    if role == .publicPin {
        guard CommandLine.arguments.count == 4 else { throw LiveConfigurationFailure.location }
        try await publicPinCase(configPath: CommandLine.arguments[2], runner: URL(fileURLWithPath: CommandLine.arguments[3]))
        exit(0)
    }
    if role == .isolationProbe { try runIsolationProbe(); exit(0) }
    if role == .survivor { try runSurvivor(); exit(0) }
    if role == .authAgent { try await runAuthAgent(); exit(0) }
    if role == .liveAgent {
        do { try await runLiveAgent() }
        catch {
            if let transport = liveAgentTransport { try? reportLiveAgentFailure(error, transport: transport) }
            throw error
        }
        exit(0)
    }
    if role == .selfTest {
        guard CommandLine.arguments.count == 2 else { report("entry", "fail", "invalid-arguments"); exit(64) }
        try await selfTest(); exit(0)
    }
    if role == .networkSpike || role == .networkSpikeVerify || role == .networkSpikeCleanup {
        guard role == .networkSpike || CommandLine.arguments.count == 3 else { exit(64) }
        rootCancellation = try RootCancellationScope(); await rootCancellation?.start()
        let products = try RootInstalledProducts()
        // Keep the trusted staged executables for subsequent recovery/verify.
        // The handoff prints an exact explicit-path removal command.
        let environment = ProcessInfo.processInfo.environment
        let identity = try InvokingIdentity.validate(uidText: environment["SUDO_UID"], gidText: environment["SUDO_GID"], lookup: InvokingIdentity.accountMatches)
        try executableIsSafe(for: identity.uid)
        if role == .networkSpike {
            guard let cancellation = rootCancellation?.cancellation, let spikeSelection else { throw GuardFailure.signalHandlers }
            let restored = try runRootNetworkSpike(invoking: identity, runner: products.runner, cancellation: cancellation, selection: spikeSelection)
            finishLane(restored ? 0 : 69)
        } else {
            try networkSpikeRecoveryCommand(nonce: .init(hex: CommandLine.arguments[2]), cleanup: role == .networkSpikeCleanup)
        }
        finishLane(0)
    }
    if role.requiresRoot {
        rootCancellation = try RootCancellationScope()
        await rootCancellation?.start()
        installedProducts = try RootInstalledProducts()
        let environment = ProcessInfo.processInfo.environment
        let identity = try InvokingIdentity.validate(
            uidText: environment["SUDO_UID"], gidText: environment["SUDO_GID"], lookup: InvokingIdentity.accountMatches
        )
        try executableIsSafe(for: identity.uid)
        let extra = selection == nil ? 0 : (policyOnStdin ? 2 : 1)
        guard CommandLine.arguments.count == (role == .live ? 4 : 2) + extra, let runner = installedProducts?.runner,
              let cancellation = rootCancellation?.cancellation else {
            throw GuardFailure.buildProductMissing
        }
        if role == .routeSliceCases {
            var policy = RouteSliceQuiescence.Policy.empty
            if policyOnStdin {
                guard let read = RouteSliceQuiescence.readPolicy(from: 0) else {
                    report("production-readiness", "fail", "quiescence-policy-unreadable"); exit(64)
                }
                policy = read
            }
            try runRouteSliceCases(invoking: identity, runner: runner, cancellation: cancellation, selection: selection, policy: policy)
            finishLane(0)
        }
        if role == .rootCases {
            try await runRootCases(invoking: identity, runner: runner, cancellation: cancellation)
            if ProcessInfo.processInfo.operatingSystemVersion.majorVersion != 15 { report("macos-15", "blocked", "no-host") }
            finishLane(0)
        }
        if role == .live {
            // The first line, before anything is touched.
            report("live-routes", "explained", "sets-the-routes-of-this-vpn-until-the-run-ends")
            var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw GuardFailure.executableUnsafe }
            let source = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            let invocation = try RootLaneLock()
            defer { withExtendedLifetime(invocation) {} }
            _ = try installDevelopmentRunnerIdentity(at: runner)
            guard let slots = LiveSlots.parse(CommandLine.arguments[3]) else { throw LiveConfigurationFailure.schema }
            try rootLiveCase(config: CommandLine.arguments[2], slots: slots, invoking: identity, source: source, runner: runner, cancellation: cancellation)
            finishLane(0)
        }
    }
    report("entry", "blocked", "case-implementation-pending")
    if ProcessInfo.processInfo.operatingSystemVersion.majorVersion != 15 { report("macos-15", "blocked", "no-host") }
    finishLane(69)
} catch RootRunFailure.interrupted {
    report("root-cases", "fail", "interrupted-owned-resource-cleanup-complete"); finishLane(130)
} catch let failure as GuardFailure {
    report("entry", "fail", failure.rawValue); finishLane(77)
} catch let failure where routeSliceCleanEnding(failure) != nil {
    // The case recorded its own grade, and the owned-resource cleanup after
    // it completed (a failed cleanup throws its own error instead).
    if let ending = routeSliceCleanEnding(failure) {
        report("route-slice-cases", ending.status, ending.reason)
        finishLane(ending.exit)
    }
    finishLane(70)
} catch {
    report("entry", "fail", "lane-operation-failed:" + laneFailureLabel(error)); finishLane(70)
}
#else
print("{\"caseID\":\"entry\",\"reason\":\"debug-build-required\",\"status\":\"fail\"}")
exit(77)
#endif
