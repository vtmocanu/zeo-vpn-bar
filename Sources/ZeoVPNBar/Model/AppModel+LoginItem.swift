extension AppModel {
    var loginItemDisplay: LoginItemDisplay {
        LoginItemDisplay(status: loginItemStatus, isChanging: loginItemIsChanging, failedChange: loginItemFailedChange)
    }

    /// Reads the state from macOS. Called at start, when the app becomes
    /// active, when the Settings page appears and around each change, because
    /// the user can change it in System Settings at any time.
    func refreshLoginItem() async {
        guard !isStopped else { return }
        loginItemReads += 1
        let read = loginItemReads
        let status = await dependencies.loginItem.status()
        // A read that began later already answered.
        guard read > loginItemPublishedRead else { return }
        loginItemPublishedRead = read
        if loginItemStatus != status { loginItemFailedChange = nil }
        loginItemStatus = status
    }

    /// Turns the login item on or off, one change at a time. The state read
    /// back decides whether it worked.
    func setOpensAtLogin(_ value: Bool) async { _ = await unlessStopped { await changeOpensAtLogin(value) } }

    private func changeOpensAtLogin(_ value: Bool) async {
        guard !loginItemIsChanging else { return }
        loginItemIsChanging = true
        loginItemFailedChange = nil
        defer { loginItemIsChanging = false }
        // The checkbox can show a state from before a change in System Settings.
        await refreshLoginItem()
        let service = dependencies.loginItem
        switch (value, loginItemStatus) {
        case (true, .off): await service.turnOn()
        case (false, .on): await service.turnOff()
        default: return
        }
        await refreshLoginItem()
        if loginItemStatus == (value ? .off : .on) { loginItemFailedChange = value }
    }

    func openLoginItemSettings() {
        if !isStopped { dependencies.loginItem.openSystemSettings() }
    }
}
