#if DEBUG
import Foundation
import Darwin
import PrivilegedLaneProtocol
@testable import ZeoVPNHelperCore

func networkSpikeWorkerFailure(_ error: any Error, stage: NetworkSpikeWorkerStage) -> NetworkSpikeWorkerFailure {
    if let failure = error as? NetworkSpikeWorkerFailure { return failure }
    if let refusal = error as? RootNetworkSpikeRouteRefusal {
        return .init(stage: stage, errorID: refusal.conflict.state == .unavailable ? .routeObservationUnavailable : .routePresentBeforeAdd,
                     errnoCode: refusal.conflict.errnoCode, routeConflict: refusal.conflict)
    }
    let id: NetworkSpikeWorkerErrorID
    var code: Int32?
    switch error {
    case InterfaceCaseFailure.noUnit: id = .tunnelUnitsExhausted
    case TunnelInterfaceError.unitBusy: id = .tunnelBusy
    case TunnelInterfaceError.unexpectedName: id = .tunnelName
    case TunnelInterfaceError.failed(let value): id = .tunnelSystem; code = value
    case let value as POSIXError: id = .posix; code = value.code.rawValue
    case LaneMessageError.truncated: id = .channelTruncated
    case LaneMessageError.ioFailure: id = .channelIO
    case is LaneMessageError: id = .channelInvalid
    case RootNetworkSpikeFailure.protocolViolation: id = .protocolViolation
    case RootNetworkSpikeFailure.worker: id = .worker
    case RootNetworkSpikeFailure.baseline: id = .baseline
    case RootNetworkSpikeFailure.cleanup: id = .cleanup
    case RootNetworkSpikeFailure.lookupClientRefused: id = .lookupClientRefused
    case RootNetworkSpikeFailure.lookupClientFailed: id = .lookupClientFailed
    case RootRunFailure.interrupted: id = .interrupted
    case GuardFailure.invokingIdentity: id = .identity
    case is EncodingError: id = .encoding
    case is DecodingError: id = .decoding
    default: id = .unexpected
    }
    return .init(stage: stage, errorID: id, errnoCode: code)
}

func networkSpikeWorkerStage<T>(_ stage: NetworkSpikeWorkerStage, _ operation: () throws -> T) throws -> T {
    do { return try operation() }
    catch RootRunFailure.interrupted { throw RootRunFailure.interrupted }
    catch { throw networkSpikeWorkerFailure(error, stage: stage) }
}

func networkSpikeSendWorkerFailure(_ error: any Error, stage: NetworkSpikeWorkerStage, to descriptor: Int32) {
    do {
        try LaneMessage.configureSocket(descriptor, timeoutSeconds: 1)
        try NetworkSpikeWorkerMessage.failed(networkSpikeWorkerFailure(error, stage: stage)).frame().write(to: descriptor)
    } catch { /* Diagnostic failure must not replace the operation failure. */ }
}

struct NetworkSpikeWorkerFailureRecord: Encodable {
    let schemaVersion = 1
    let scope = "workerFailure"
    let caseID: NetworkSpikeCase
    let method: NetworkSpikeMethod
    let failure: NetworkSpikeWorkerFailure?
    let parentError: NetworkSpikeWorkerErrorID
    let exitStatus: Int32?
    let signal: Int32?
    let forced: Bool?
}

func networkSpikeReportWorkerFailure(caseID: NetworkSpikeCase, method: NetworkSpikeMethod,
                                    failure: NetworkSpikeWorkerFailure?, parentError: NetworkSpikeWorkerErrorID,
                                    outcome: LaneChildOutcome?) {
    let record = NetworkSpikeWorkerFailureRecord(caseID: caseID, method: method, failure: failure,
        parentError: parentError, exitStatus: outcome?.exitStatus, signal: outcome?.signal, forced: outcome?.forced)
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportRouteContext(_ record: NetworkSpikeRouteContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportLANContext(_ record: NetworkSpikeLANContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportServerCoverContext(_ record: NetworkSpikeServerCoverContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportGuardContext(_ record: NetworkSpikeGuardContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportQueryTimeline(_ record: NetworkSpikeQueryTimelineRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportNeighbourContext(_ record: NetworkSpikeNeighbourContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportFaultContext(_ record: NetworkSpikeFaultContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportHeldFlowContext(_ record: NetworkSpikeHeldFlowContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportRetryContext(_ record: NetworkSpikeRetryContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportReplacementContext(_ record: NetworkSpikeReplacementContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) { _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO) }
}

func networkSpikeReportReplacementDiagnostics(_ record: NetworkSpikeReplacementDiagnosticsRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) { _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO) }
}

func networkSpikeReportMarkerContext(_ record: NetworkSpikeMarkerContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) { _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO) }
}

func networkSpikeReportMarkerSummary(_ record: NetworkSpikeMarkerSummaryRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) { _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO) }
}

func networkSpikeReportBoundaryContext(_ record: NetworkSpikeBoundaryContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) { _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO) }
}

func networkSpikeReportBoundarySummary(_ record: NetworkSpikeBoundarySummaryRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) { _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO) }
}

func networkSpikeReportReadinessFailureContext(_ record: NetworkSpikeReadinessFailureContextRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) { _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO) }
}

func networkSpikeReportSourceProbe(_ record: NetworkSpikeSourceProbeRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportTCPControl(_ record: NetworkSpikeTCPControlRecord) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(record) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}

func networkSpikeReportCleanup(_ report: NetworkSpikeCleanupReport) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    if let bytes = try? encoder.encode(report) {
        _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO)
    }
}
#endif
