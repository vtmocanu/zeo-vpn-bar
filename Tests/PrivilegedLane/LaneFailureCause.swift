#if DEBUG
import Foundation
import PrivilegedLaneProtocol
import VPNRuntime

/// The runtime's failure cause as a fixed case name. Payloads (exit statuses,
/// keychain statuses, nested helper failures) are dropped.
enum LaneFailureCause {
    static let prefix = "failure-cause:"

    static func name(_ cause: RuntimeFailureCause) -> String {
        switch cause {
        case .userCancelled: "userCancelled"
        case .authenticationRejected: "authenticationRejected"
        case .helperDenied(.helper): "helperDenied-helper"
        case .helperDenied(.leaseIntentNotRecorded): "helperDenied-leaseIntentNotRecorded"
        case .timedOut(.connecting): "timedOut-connecting"
        case .timedOut(.disconnecting): "timedOut-disconnecting"
        case .processExited: "processExited"
        case .cleanupFailed: "cleanupFailed"
        case .credentialStoreFailure: "credentialStoreFailure"
        case .pinMismatch: "pinMismatch"
        case .samlRequired: "samlRequired"
        case .unsupportedForm: "unsupportedForm"
        case .gatewayUnreachable: "gatewayUnreachable"
        case .gatewayRouteUnusable: "gatewayRouteUnusable"
        case .stoppedPassingData: "stoppedPassingData"
        case .runnerUntrusted: "runnerUntrusted"
        case .interfaceUnavailable: "interfaceUnavailable"
        case .identityUnavailable: "identityUnavailable"
        case .identityFileFailed: "identityFileFailed"
        case .certificatePassphrase: "certificatePassphrase"
        case .launchFailed: "launchFailed"
        case .engineCrashed: "engineCrashed"
        case .engineExited: "engineExited"
        case .helperStopped: "helperStopped"
        case .invalidMetadata: "invalidMetadata"
        case .ipChangedOnReconnect: "ipChangedOnReconnect"
        case .sessionRejected: "sessionRejected"
        case .invalidAuthResult: "invalidAuthResult"
        case .importUnusable: "importUnusable"
        case .keychainLocked: "keychainLocked"
        case .keyPassphrase: "keyPassphrase"
        case .helperTooOld: "helperTooOld"
        case .serverCertificate: "serverCertificate"
        case .clientCertificate: "clientCertificate"
        case .nameNotAnswered: "nameNotAnswered"
        case .serverNotAnswering: "serverNotAnswering"
        case .serverLost: "serverLost"
        case .noCommonCipher: "noCommonCipher"
        case .serverTooOld: "serverTooOld"
        case .serverCompression: "serverCompression"
        case .handshakeFailed: "handshakeFailed"
        case .serverEnded: "serverEnded"
        case .networkSettingsChanged: "networkSettingsChanged"
        case .exclusionUnreadable: "exclusionUnreadable"
        case .networkApplyFailed: "networkApplyFailed"
        case .routeSliceBusy: "routeSliceBusy"
        }
    }

    static let names: Set<String> = baseNames.union(sliceNames)

    private static let sliceNames: Set<String> = ["networkApplyFailed", "routeSliceBusy"]

    private static let baseNames: Set<String> = [
        "userCancelled", "authenticationRejected", "helperDenied-helper", "helperDenied-leaseIntentNotRecorded",
        "timedOut-connecting", "timedOut-disconnecting", "processExited", "cleanupFailed", "credentialStoreFailure",
        "pinMismatch", "samlRequired", "unsupportedForm", "gatewayUnreachable", "gatewayRouteUnusable",
        "stoppedPassingData", "runnerUntrusted", "interfaceUnavailable", "identityUnavailable", "identityFileFailed", "certificatePassphrase", "launchFailed",
        "engineCrashed", "engineExited", "helperStopped", "invalidMetadata", "ipChangedOnReconnect",
        "sessionRejected", "invalidAuthResult", "importUnusable", "keychainLocked", "keyPassphrase", "helperTooOld",
        "serverCertificate", "clientCertificate", "nameNotAnswered", "serverNotAnswering", "serverLost", "noCommonCipher", "serverTooOld", "serverCompression",
        "handshakeFailed", "serverEnded", "networkSettingsChanged", "exclusionUnreadable",
    ]

    static func body(_ cause: RuntimeFailureCause) -> Data { Data((prefix + name(cause)).utf8) }

    static func decode(_ body: Data) throws -> String {
        let text = String(decoding: body, as: UTF8.self)
        guard text.hasPrefix(prefix), names.contains(String(text.dropFirst(prefix.count))) else {
            throw LaneMessageError.unknownKind
        }
        return String(text.dropFirst(prefix.count))
    }

    static func selfTest() throws {
        guard try decode(body(.processExited(status: 77))) == "processExited",
              try decode(body(.timedOut(.connecting))) == "timedOut-connecting" else { throw LaneMessageError.unknownKind }
        for invalid in ["failure-cause:/private/value", "failure-cause:", "cause:pinMismatch"] {
            do { _ = try decode(Data(invalid.utf8)); throw LaneMessageError.ioFailure } catch LaneMessageError.unknownKind {}
        }
    }
}
#endif
