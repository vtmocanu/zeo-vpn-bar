extension AppModel {
    /// Reads the helper status. Called on start, on app activation, after a
    /// registration request, and from Check again; never on a timer.
    func refreshHelperStatus() async {
        let observation = await dependencies.helperStatusSource.observe()
        helperStatus = HelperStatus.resolve(registration: observation.registration, probe: observation.probe)
    }

    func performHelperAction(_ action: HelperAction) async {
        guard helperStatus.actions.contains(action) else { return }
        switch action {
        case .installHelper:
            let result = await dependencies.helperStatusSource.register()
            helperMessage = result == .failed ? .helperRegistrationFailed : nil
            await refreshHelperStatus()
        case .openSystemSettings:
            dependencies.helperStatusSource.openSystemSettings()
        case .checkAgain:
            helperMessage = nil
            await refreshHelperStatus()
        }
    }
}
