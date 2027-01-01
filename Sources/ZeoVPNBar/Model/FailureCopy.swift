import VPNRuntime

/// What a profile's page says about an attempt that failed. The runtime gives
/// a cause, not when it happened: several causes can also end a tunnel that
/// was up, so no text says whether one was. Some causes also cover a reply
/// the app did not get, and the texts say no more than that.
struct FailureCopy: Equatable, Sendable {
    let title: String
    let explanation: String
    let nextStep: String?

    /// `offersReplacement` is true while the page offers to replace a saved
    /// credential that was rejected or did not open the client certificate.
    init(_ cause: RuntimeFailureCause, offersReplacement: Bool = false, offersKeyReview: Bool = false) {
        switch cause {
        case .userCancelled:
            self.init(title: "Cancelled", "The connection attempt was cancelled.")
        case .authenticationRejected:
            self.init(
                title: "Sign-in rejected",
                "The sign-in was not accepted. Automatic reconnect does not try again after this.",
                offersReplacement
                    ? "If the saved credential is out of date, replace it."
                    : "Check the username and what you enter, then try again."
            )
        case .helperDenied(.helper(let failure)):
            self.init(
                "The privileged helper did not confirm a request for this connection ("
                    + UIText.cleanupCode(CleanupFailureCode(failure)) + ").",
                "Check the helper's status, then try again."
            )
        case .helperDenied(.leaseIntentNotRecorded):
            self.init("The helper lease for this connection could not be recorded on this Mac.", Self.tryAgain)
        case .timedOut(.connecting):
            self.init("The connection was not ready in time.", "Check this Mac's network connection, then try again.")
        case .timedOut(.disconnecting):
            self.init("The app timed out waiting for the VPN engine to stop.")
        case .processExited(let status):
            self.init(status.map { "The VPN engine exited (status \($0))." } ?? "The VPN engine exited.", Self.tryAgain)
        case .cleanupFailed:
            self.init("Cleanup of this connection failed.")
        case .credentialStoreFailure(let status):
            self.init("A saved credential could not be read. " + UIText.keychain(status: status), Self.tryAgain)
        case .pinMismatch:
            // Sign-in checks every saved pin, the tunnel only one of them, so
            // the text does not say that no saved pin matches.
            self.init(
                "The server's public key failed this profile's pin check, so this attempt was stopped.",
                offersKeyReview
                    ? "The server may have a new key. Review it before you connect again."
                    : "Verify the full public-key pin with your VPN administrator before changing it."
            )
        case .samlRequired:
            self.init("The gateway requires browser sign-in, which this app does not support.", Self.askAdministrator)
        case .unsupportedForm:
            self.init("The gateway sent a sign-in form this app cannot show.", Self.askAdministrator)
        case .gatewayUnreachable:
            self.init(
                "The gateway could not be reached.",
                "Check this Mac's network connection and the servers of this profile, then try again."
            )
        case .gatewayRouteUnusable:
            self.init(
                "There was no usable route to the gateway.",
                "Check this Mac's network connection and any other VPN on it, then try again."
            )
        case .stoppedPassingData:
            self.init(
                "This VPN stopped passing data. The app reconnected it once, but nothing arrived.",
                "Try again. If it happens again, ask your VPN administrator."
            )
        case .runnerUntrusted:
            self.init("The VPN engine's program failed verification.", "Install the app again, then try again.")
        case .interfaceUnavailable:
            self.init("The tunnel interface could not be set up.", "Disconnect a VPN you do not need, then try again.")
        case .identityUnavailable:
            self.init("The helper could not reserve a local user ID for the VPN engine.", "Disconnect a profile you do not need, then try again.")
        case .identityFileFailed:
            self.init("The client certificate could not be used.", "Choose Edit to check or import it again.")
        case .certificatePassphrase:
            self.init(
                "The passphrase does not open this profile's client certificate.",
                (offersReplacement ? "Replace the saved passphrase." : "Check the certificate passphrase, then try again.")
                    + " If it is right, the file may be damaged: import the certificate again."
            )
        case .launchFailed:
            self.init("The VPN engine could not be started.", Self.tryAgain)
        case .engineCrashed:
            self.init("The VPN engine stopped unexpectedly, or its state could not be read.", Self.tryAgain)
        case .engineExited:
            self.init("The VPN engine exited.", Self.tryAgain)
        case .helperStopped:
            self.init("The VPN engine was not available through the helper.", "Check the helper's status, then try again.")
        case .invalidMetadata:
            self.init("The network settings for this connection could not be used.", "If this keeps happening, ask your VPN administrator.")
        case .ipChangedOnReconnect:
            self.init("The tunnel's address changed when the engine reconnected.", Self.tryAgain)
        case .networkSettingsChanged:
            self.init("The VPN's address or other network settings changed when it reconnected.", Self.tryAgain)
        case .sessionRejected:
            self.init("The gateway rejected the VPN session.", "Try again to start a new sign-in.")
        case .invalidAuthResult:
            self.init("The result of the sign-in could not be used.", Self.tryAgain)
        case .importUnusable:
            self.init(
                "Zeo could not use the imported settings or keys of this profile.",
                "Try again. If it happens again, import the file again."
            )
        case .keyPassphrase:
            self.init(
                "The passphrase does not open the private key of this profile.",
                offersReplacement ? "If the saved passphrase is out of date, replace it." : "Check the passphrase, then try again."
            )
        case .keychainLocked:
            self.init("A key of this profile could not be read, because the Keychain is locked.", "Unlock this Mac, then try again.")
        case .helperTooOld:
            self.init("The installed helper cannot run this kind of VPN.", "Update the helper, then try again.")
        case .serverCertificate:
            self.init(
                "The server's certificate is not one that this profile accepts, so this attempt was stopped.",
                "Ask your VPN administrator whether the server has changed, and for a new file."
            )
        case .clientCertificate:
            self.init(
                "The client certificate of this profile was not accepted. It may have expired.",
                "Ask your VPN administrator for a new file."
            )
        case .nameNotAnswered:
            self.init(
                "The name of the server could not be looked up in time.", "Check this Mac's network connection, then try again."
            )
        case .serverNotAnswering:
            self.init(
                "The server did not answer. That also happens when the TLS key of the file is not the server's.",
                "Check this Mac's network connection, then try again. If it happens again, ask your VPN administrator for a new file."
            )
        case .serverLost:
            self.init("The connection to the server was lost.", "Check this Mac's network connection, then try again.")
        case .noCommonCipher:
            self.init("The server and this profile have no common encryption.", "Ask your VPN administrator for a new file.")
        case .serverTooOld:
            self.init("The server is too old for a safe connection.", "Ask your VPN administrator to update the server.")
        case .serverCompression:
            self.init("The server demands compression that this profile does not allow.", "Ask your VPN administrator for a new file.")
        case .handshakeFailed:
            self.init(
                "The server answered, but no connection came about.",
                "Try again. If it happens again, ask your VPN administrator."
            )
        case .serverEnded:
            self.init(
                "The server ended the connection, or it was unused for too long.",
                "Try again. If it happens again, ask your VPN administrator."
            )
        case .exclusionUnreadable(let range):
            let name = GatewayDisplayText(range ?? "", maximumCharacters: 96).value
            // Nothing but signs that cannot be shown is no name either.
            self.init(
                (name.allSatisfy { $0 == "\u{FFFD}" } ? "The server wants a range outside the VPN, but the app cannot read it."
                    : "The server wants “\(name)” outside the VPN, but the app cannot read this range.")
                    + " The connection was ended, because this traffic could have gone into the VPN.",
                "Ask your VPN administrator to give this range as an address, not as a name. Until then you can turn off "
                    + "“\(LeftOutRoutesDisplay.useGatewayRoutes)” in this profile and add the routes you need. "
                    + "A route you add may also cover this range."
            )
        case .networkApplyFailed:
            // Also when a route went missing or could not be checked later.
            self.init("The VPN stopped because its network setup failed, changed, or could no longer be verified.", Self.tryAgain)
        case .routeSliceBusy:
            self.init(
                "The helper refused the start while an incompatible connection or its own recovery was active.",
                "Disconnect incompatible connections or let helper recovery finish, then try again."
            )
        }
    }

    private static let tryAgain = "Try again."
    private static let askAdministrator = "Ask your VPN administrator for another way to sign in."

    private init(title: String = "Connection failed", _ explanation: String, _ nextStep: String? = nil) {
        self.title = title
        self.explanation = explanation
        self.nextStep = nextStep
    }
}
