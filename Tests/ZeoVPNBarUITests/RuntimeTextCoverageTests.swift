import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

@Suite("Runtime user text")
struct RuntimeTextCoverageTests {
    @Test("every current failure and action error has specific nonempty user text; production switches remain exhaustive")
    func everyCase() {
        let failures: [RuntimeFailureCause] = [.userCancelled, .authenticationRejected,
            .helperDenied(.helper(.unavailable)), .helperDenied(.leaseIntentNotRecorded),
            .timedOut(.connecting), .timedOut(.disconnecting), .processExited(status: nil), .processExited(status: 7),
            .cleanupFailed, .credentialStoreFailure(status: -25_308), .pinMismatch, .samlRequired,
            .unsupportedForm, .gatewayUnreachable, .gatewayRouteUnusable, .stoppedPassingData, .runnerUntrusted,
            .interfaceUnavailable, .identityUnavailable, .identityFileFailed, .certificatePassphrase, .launchFailed,
            .engineCrashed, .engineExited, .helperStopped, .invalidMetadata, .ipChangedOnReconnect,
            .sessionRejected, .invalidAuthResult, .importUnusable, .keychainLocked, .keyPassphrase, .helperTooOld,
            .serverCertificate, .clientCertificate, .noCommonCipher, .serverTooOld, .serverCompression, .nameNotAnswered, .serverNotAnswering, .serverLost,
            .handshakeFailed, .serverEnded, .networkSettingsChanged, .exclusionUnreadable(range: nil)]
        let errors: [RuntimeError] = [.backendNotInstalled(.openConnect), .backendNotInstalled(.openVPN),
            .profileNotFound, .profileDeletionInProgress, .attemptInProgress, .helperRemovalInProgress, .appQuitting,
            .startWithdrawn, .cleanupOwed,
            .staleAttempt, .invalidPhase, .profileIncomplete, .settingsChanged, .stalePrompt, .promptBeingAnswered, .unexpectedSlot,
            .persistenceForbidden, .cleanupUnavailable(.manifestRecovery), .cleanupUnavailable(.profileStoreUnavailable),
            .profileStore(.profileNotFound), .profileStore(.profileChanged), .credentialStore(status: -25_308)]
        #expect(failures.allSatisfy { !RuntimeText.failure($0).isEmpty })
        #expect(errors.allSatisfy { !UIText.runtime($0).isEmpty })
        #expect(UIText.runtime(.profileIncomplete) == "The profile is missing settings required by its engine.")
        #expect(UIText.runtime(.stalePrompt).contains("answered or replaced"))
        #expect(UIText.runtime(.staleAttempt).contains("ended"))
        #expect(RuntimeText.failure(.sessionRejected).contains("sign in again"))
        #expect(RuntimeText.failure(.samlRequired).contains("not supported"))
        // OpenConnect ends this way only for another address, OpenVPN for any other setting too.
        #expect(!FailureCopy(.ipChangedOnReconnect).explanation.contains("settings"))
        #expect(FailureCopy(.networkSettingsChanged).explanation.contains("other network settings"))
        // The way out names the switch as the editor does.
        #expect(FailureCopy(.exclusionUnreadable(range: nil)).nextStep?.contains("“\(LeftOutRoutesDisplay.useGatewayRoutes)”") == true)
    }
}
