import ProfileStore
import VPNCore
import VPNRuntime

/// Connects ``ReconnectSupervisor`` to the model. The supervisor decides when
/// a try starts; the try itself takes the same path as a manual Connect.
extension AppModel {
    /// A Connect of the user's that is on its way to the runtime.
    struct ManualConnect {
        let permit: ReconnectPermit
        let ending: EndingTry?
    }

    /// Call as soon as the user asks to connect, before any check, so a
    /// refused Connect cancels a waiting retry too, and a Disconnect finds
    /// this one from here on. A Connect that then goes no further must call
    /// ``ReconnectSupervisor/manualAttemptRefused(_:_:)``.
    func beginManualConnect(_ profileID: ProfileID, _ attemptID: AttemptID) -> ManualConnect {
        let ending = reconnect.manualConnectWillStart(profileID)
        return ManualConnect(permit: reconnect.manualAttemptRequested(profileID, attemptID), ending: ending)
    }

    func makeReconnectSupervisor() -> ReconnectSupervisor {
        ReconnectSupervisor(.init(
            isEnabled: { [weak self] profileID in
                guard let self, reconnectOffRequests[profileID] == nil else { return false }
                return localPreferences?.reconnectAutomatically(profileID) ?? false
            },
            control: { [weak self] profileID in
                guard let self, let profile = profiles.first(where: { $0.id == profileID }) else { return nil }
                return connectControl(for: profile)
            },
            connect: { [weak self] profileID, attemptID, permit in
                guard let self else { return .refused }
                notifications.automaticTryWillStart(profileID, attemptID)
                switch await startAttempt(
                    profileID, promptingFor: [], attemptID: attemptID, permit: permit, automatic: true
                ) {
                case .started: return .started
                case .refused(.runtime(.cleanupOwed)): return .cleanupOwed
                case .refused, .withdrawn: return .refused
                }
            },
            endAttempt: { [weak self] profileID, attemptID in
                // Throws when that attempt never started or already ended.
                try? await self?.coordinator.disconnect(profileID: profileID, expectedAttempt: attemptID)
            },
            gaveUp: { [weak self] profileID in
                self?.notifications.handle { $0.reconnectGaveUp(profileID, visible: $1) }
                self?.notifications.sounds.handle { $0.reconnectGaveUp(profileID) }
            },
            now: { [weak self] in self?.reconnectNow() ?? .current() },
            sleep: reconnectSleep
        ))
    }

    /// Turns the option on or off for one profile. Returns why it was refused,
    /// if it was.
    @discardableResult
    func setReconnectAutomatically(_ value: Bool, for profileID: ProfileID) async -> UIMessage? {
        // Off counts from here: a waiting retry ends at once, and a drop
        // during the write starts none, also if the write then fails.
        if !value {
            reconnectOffRequests[profileID, default: 0] += 1
            reconnect.endSequence(profileID)
        }
        defer {
            if !value {
                let remaining = reconnectOffRequests[profileID, default: 1] - 1
                reconnectOffRequests[profileID] = remaining > 0 ? remaining : nil
            }
        }
        return await changeLocalPreferences { try await $0.setReconnectAutomatically(value, for: profileID) }
    }

    /// Runs one change of this Mac's preferences and reads them back. Returns
    /// why it failed, if it did.
    func changeLocalPreferences(_ change: (ProfileStore) async throws -> Void) async -> UIMessage? {
        var refusal: UIMessage?
        do {
            try await change(profileStore)
        } catch let error as ProfileStoreError {
            refusal = .profileStore(error)
        } catch let error as LocalPreferencesError {
            refusal = .localPreferences(error)
        } catch {
            refusal = .unexpected
        }
        await beforePreferencesReadback?()
        // Read back after a failure too: the new value can be on disk.
        await readLocalPreferences()
        return refusal
    }

    /// The retry, or the reason it stopped, as the profile's page shows it.
    func shownReconnect(_ profileID: ProfileID) -> ReconnectStatus? {
        reconnect.statuses[profileID]?.shown(beside: runtimeStates[profileID] ?? .disconnected)
    }

    func readLocalPreferences() async {
        let read = await profileStore.localPreferences
        localPreferences = read
        checks?.newCheckSchedule = read.newCheckSchedule
        applyNotificationSettings(read)
    }
}
