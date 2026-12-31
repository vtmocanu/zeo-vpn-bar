import AppKit
import Foundation
import ProfileStore
import VPNCore

/// The expiry of client certificates, kept current without polling.
extension AppModel {
    /// The warning for the saved certificate of `profile`, if one is due.
    func certificateWarning(for profile: VPNProfile) -> String? {
        guard let identity = clientCertificate(of: profile) else { return nil }
        let calendar = certificateCalendar()
        return ClientIdentityExpiry(certificateDetails[identity], now: certificateNow, calendar: calendar)
            .warning(in: calendar.timeZone)
    }

    /// The certificate that `profile` signs in with: a copy of its own, or the
    /// one of its import. A build without OpenVPN reads no imports.
    func clientCertificate(of profile: VPNProfile) -> ClientIdentityID? {
        profile.backend == .openVPN
            ? openVPNRecord(profile.id)?.clientCertificateID : Self.clientIdentity(profile.backendExtension)
    }

    /// Reads the stored details again. A slower, older read is dropped.
    func reloadCertificateDetails() async {
        certificateGeneration &+= 1
        let generation = certificateGeneration
        let found = storeStatus == .ready ? (try? await profileStore.clientIdentityDetails()) ?? [:] : [:]
        guard generation == certificateGeneration else { return }
        certificateDetails = found.merging(openVPNCertificateDetails) { $1 }
        refreshCertificateExpiry()
    }

    /// Takes the current time and sets the one timer for the next moment at
    /// which a shown state can change: midnight, or the next expiry.
    ///
    /// The timer runs on a clock that counts sleep, so it is due right after a
    /// wake. It only leads back here, where the date is read again.
    func refreshCertificateExpiry() {
        // Read before the date, so a sleep in between ends the wait early.
        let instant = certificateInstant()
        let now = certificateDate()
        certificateNow = now
        applyNotificationCertificates()
        certificateTimer?.cancel()
        certificateTimer = nil
        guard !isStopped else { return }
        let upcoming = (certificateDetails.values.compactMap(\.expires) + [draftCertificateExpiry].compactMap(\.self))
            .filter { $0 > now }
        guard let expiry = upcoming.min() else { return }
        let midnight = certificateCalendar().dateInterval(of: .day, for: now)?.end ?? expiry
        // A fixed deadline: the task may start late, even after a sleep.
        let deadline = instant + .seconds(min(expiry, midnight).timeIntervalSince(now))
        certificateTimer = Task { [weak self, certificateSleep] in
            do { try await certificateSleep(deadline) } catch { return }
            guard !Task.isCancelled else { return }
            self?.refreshCertificateExpiry()
        }
    }

    /// The expiry of a certificate that only the open editor knows, or nil.
    func setDraftCertificateExpiry(_ expiry: Date?) {
        guard draftCertificateExpiry != expiry else { return }
        draftCertificateExpiry = expiry
        refreshCertificateExpiry()
    }

    /// A clock or time zone change makes the timer's wait wrong. The system
    /// posts a day change that happened during sleep on wake, but does not say
    /// how soon, so the timer covers midnight as well.
    func observeCertificateDates() {
        let names: [Notification.Name] = [
            .NSCalendarDayChanged, .NSSystemClockDidChange, .NSSystemTimeZoneDidChange,
            NSApplication.didBecomeActiveNotification,
        ]
        certificateObservers = names.map { name in
            certificateNotices.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in self?.refreshCertificateExpiry() }
            }
        }
    }
}
