import AppControl

/// The running app's command-line control endpoint (PRD #8). It answers only
/// this user's processes and only from the model, so the tool can do nothing
/// the UI cannot.
final class AppControlEndpoint: Sendable {
    /// Why the endpoint is off; kept for tests and future display.
    enum Unavailable: Equatable, Sendable {
        case noUserDirectory
        case socket(ControlSocketError)
    }

    private let server: ControlServer

    /// Internal so a test can serve the app's own handler through a wrapper.
    init(server: ControlServer) {
        self.server = server
    }

    /// Opens and starts the endpoint, or returns nil when it cannot. A second
    /// app instance finds the endpoint already served and leaves it alone.
    @MainActor
    static func start(model: AppModel, location: ControlEndpointLocation?) -> AppControlEndpoint? {
        switch open(model: model, location: location) {
        case .success(let endpoint): return endpoint
        case .failure: return nil
        }
    }

    @MainActor
    static func open(model: AppModel, location: ControlEndpointLocation?) -> Result<AppControlEndpoint, UnavailableError> {
        guard let location else { return .failure(UnavailableError(reason: .noUserDirectory)) }
        do {
            let listener = try ControlListener(location: location)
            let server = ControlServer(listener: listener, handler: AppControlHandler(model: model))
            try server.start()
            return .success(AppControlEndpoint(server: server))
        } catch {
            return .failure(UnavailableError(reason: .socket(error)))
        }
    }

    struct UnavailableError: Error, Equatable {
        let reason: Unavailable
    }

    /// What quitting does to the control channel, however the quit started
    /// (the menu's Quit or `zeovpn quit`): end every follow and waiting
    /// command, then stop the endpoint.
    @MainActor
    static func shutDown(model: AppModel, endpoint: AppControlEndpoint?) {
        // Every terminate path ends here: from now on no new attempt starts,
        // also one already on its way to the runtime.
        model.coordinator.markQuitting()
        model.reconnect.disarmAll()
        model.finishControlFollows()
        model.notifications.shutDown()
        model.finishTakingBackCertificateMarks()
        endpoint?.stop()
    }

    /// Called on the main actor at quit, after the model ended its follows.
    /// It waits briefly for followers only, so each gets its followEnd frame
    /// before the process exits; a plain connection may be waiting for this
    /// same main actor, so it is not waited for and ends at its deadline.
    func stop() {
        server.stop(timeout: 1, waitingFor: .followers)
    }
}
