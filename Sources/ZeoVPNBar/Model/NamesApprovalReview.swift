import Foundation
import Observation
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// One look at what a VPN asks for, up to the user's yes. The yes counts for
/// the proposal that was shown and for no other.
@MainActor @Observable
final class NamesApprovalReview: Identifiable {
    enum Phase: Equatable {
        case reading
        case asking(NamesProposal, Note?)
        /// macOS's dialog is open.
        case confirming(NamesProposal)
        case sending(NamesProposal)
        case approved(NamesProposal)
        case nothingWaits
        /// The same, found after the user chose to approve.
        case ended
        case unavailable
        /// The yes was sent and the helper's answer did not arrive.
        case unknown
    }

    /// Why the same window asks again. Nothing was approved in any of them.
    enum Note: Equatable, CaseIterable {
        case changed, renewed, cancelled, notConfirmed, noPassword, noDialog, notSaved, full
    }

    let profileID: ProfileID
    let vpnName: String
    private(set) var phase = Phase.reading
    /// Names that are approved now and that a yes to the shown list ends.
    private(set) var ending: [DNSDomain] = []
    /// What the shown list has that was not approved before.
    private(set) var new = NewInProposal()
    /// Whether the user approved anything for this VPN before.
    private(set) var hasEarlier = false
    /// The shown list has one server, and the profile does not list it at this
    /// moment. It says nothing about the profile at the connect: the user can
    /// have changed it since.
    private(set) var isUnlisted = false
    /// What the user should know about certificate rules in place of keys.
    enum RulesNote: Equatable {
        /// They name no server.
        case anyServer
        /// They are not those of the import as it is now. The app has only
        /// their digest, so it cannot say whether they name a server.
        case notInFile
    }

    private(set) var rulesNote: RulesNote?
    @ObservationIgnored private let model: AppModel
    @ObservationIgnored private var isClosed = false
    /// The connection that the shown proposal belongs to.
    @ObservationIgnored private var attempt: AttemptID?
    @ObservationIgnored private var keptBefore: [KeptNamesApproval] = []
    @ObservationIgnored private var hasStarted = false
    /// Set with the phase that shows it.
    @ObservationIgnored private var hint: NamesApprovalState.Reconnect?

    init(model: AppModel, profile: VPNProfile) {
        self.model = model
        profileID = profile.id
        vpnName = DisplayText.sanitize(profile.displayName)
    }

    private var service: any NamesApprovalService { model.dependencies.namesApproval }

    func start() async {
        guard !hasStarted else { return }
        hasStarted = true
        await show(note: nil)
    }

    /// Asks macOS to confirm, then sends the yes for the shown proposal.
    func approve() async {
        guard case .asking(let shown, _) = phase, !isClosed else { return }
        phase = .confirming(shown)
        // No dialog for something that is already out of date. The helper
        // renews a request that nobody read for a while: the same list for the
        // same connection is still what the user said yes to.
        let shownAttempt = attempt
        guard let current = await read() else { return }
        guard let proposal = current, attempt == shownAttempt, proposal.isInUse == shown.isInUse, isShown(proposal, instead: shown) else {
            return settle(current, insteadOf: shown)
        }
        phase = .confirming(proposal)
        let result = await model.dependencies.ownerConfirmation.confirm(reason: NamesApprovalText.reason(vpnName))
        guard !isClosed else { return }
        switch result {
        case .confirmed: break
        case .cancelled: phase = .asking(proposal, .cancelled); return
        case .notConfirmed: phase = .asking(proposal, .notConfirmed); return
        case .noPassword: phase = .asking(proposal, .noPassword); return
        case .unavailable: phase = .asking(proposal, .noDialog); return
        }
        // What a yes would do can change while the dialog is open.
        guard let latest = await read() else { return }
        guard latest == proposal, attempt == shownAttempt, isShown(proposal, instead: shown) else { return settle(latest, insteadOf: shown) }
        phase = .sending(proposal)
        let yes = NamesAnswerID()
        let answer = await service.approve(proposal, for: profileID, attempt: attempt, answer: yes, through: model.coordinator)
        switch answer {
        case .approved, .starting:
            phase = .approved(proposal)
            model.namesApprovals[profileID, default: NamesApprovalState()].takeBackProblem = nil
            sayHowItGoesOn(for: proposal, yes, said: answer == .starting ? .starting : .nextConnection)
        case .notCurrent:
            if let current = await read() { settle(current, insteadOf: proposal) }
        case .notSaved: phase = .asking(proposal, .notSaved)
        case .full: phase = .asking(proposal, .full)
        case .unknown:
            phase = .unknown
            // What the helper keeps does not say which yes it came from, so
            // this one stays unknown. A new one for the same names counts from
            // the next connection, though, and the page says so beside it.
            // The report can name this very proposal later, also when this
            // reading fails.
            sayHowItGoesOn(for: proposal, yes, said: .nothing)
            if let kept = try? await service.read(for: profileID).kept, kept.contains(where: { isNew($0, for: proposal) }) {
                sayHowItGoesOn(for: proposal, yes, said: .nextConnection)
            }
        }
        await model.reloadNamesApproval(profileID)
    }

    private func sayHowItGoesOn(for proposal: NamesProposal, _ yes: NamesAnswerID, said: NamesApprovalState.Reconnect.Said) {
        guard said != .nextConnection || !proposal.isInUse, let attempt else { return }
        let hint = NamesApprovalState.Reconnect(attempt: attempt, names: proposal.names, token: proposal.token, answer: yes, said: said)
        (self.hint, model.namesApprovals[profileID, default: NamesApprovalState()].reconnect) = (hint, hint)
    }

    /// How the approved names go on. Nil when there is nothing to start, or
    /// when that connection is over.
    var namesStart: NamesStart? {
        hint.flatMap { model.namesStart($0, for: profileID) }
    }

    /// The window closes. A confirmation after this sends nothing; a yes that
    /// is already on its way is not called back.
    func close() {
        isClosed = true
        if case .confirming = phase { model.dependencies.ownerConfirmation.cancel() }
    }

    private func show(note: Note?) async {
        guard let current = await read() else { return }
        settle(current, note: note)
    }

    private func isNew(_ kept: KeptNamesApproval, for proposal: NamesProposal) -> Bool {
        guard case .since = kept.term else { return false }
        return kept.names == proposal.names && !keptBefore.contains { $0.names == kept.names && $0.term == kept.term }
    }

    /// An earlier approval with an end date stops counting. One that was given
    /// in the app stays beside the new one, unless it is for the same DNS
    /// servers and names of the gateway: the helper then replaces it, except
    /// where one of the two is for a port that the profile did not list. The
    /// helper does not say which are, so the text says only that names can stop.
    private func names(endedBy proposal: NamesProposal) -> [DNSDomain] {
        keptBefore.flatMap { kept in
            if case .since = kept.term, !isSameList(kept.names, proposal.names) { return [DNSDomain]() }
            return kept.names.missing(in: proposal.names)
        }
    }

    private func isSameList(_ kept: ApprovedNames, _ names: ApprovedNames) -> Bool {
        Set(kept.servers) == Set(names.servers) && Set(kept.gatewayNames) == Set(names.gatewayNames)
    }

    private func isForUnlisted(_ names: ApprovedNames) -> Bool {
        guard names.gateways.count == 1, let profile = model.profiles.first(where: { $0.id == profileID }) else { return false }
        return !profile.endpoints.contains(names.gateways[0])
    }

    private func rulesNote(_ names: ApprovedNames) -> RulesNote? {
        guard !names.rules.isEmpty else { return nil }
        // The connection can be older than the import.
        guard let trust = model.openVPNRecord(profileID)?.settings.trust, let digest = OpenVPNTrustDigest(trust),
              names.rules.allSatisfy({ $0 == digest }) else { return .notInFile }
        if case .authority(_, _, name: nil) = trust { return .anyServer }
        return nil
    }

    private func marks(in proposal: NamesProposal) -> NewInProposal {
        let profile = model.profiles.first { $0.id == profileID }
        let policy = profile?.networkPolicyExtension
        var listed = NewInProposal.Listed(servers: policy?.dnsServers ?? [], names: policy?.extraDomains ?? [], gateways: profile?.endpoints ?? [])
        if case .openConnect(let settings)? = profile?.backendExtension { listed.keys = settings.serverPins }
        if let record = model.openVPNRecord(profileID), let digest = OpenVPNTrustDigest(record.settings.trust) { listed.rules = [digest] }
        return NewInProposal(proposal.names, since: keptBefore.map(\.names), profile: listed)
    }

    /// Whether the next connection uses other settings than this one.
    var policyChanged: Bool { model.policyChangedSinceConnect(profileID) }

    /// Whether the names work at this moment, by the helper's report.
    var namesWork: Bool { model.namesWork(for: profileID) }

    /// Whether the window looks the same with it.
    private func isShown(_ proposal: NamesProposal, instead shown: NamesProposal) -> Bool {
        proposal.names == shown.names && names(endedBy: proposal) == ending && marks(in: proposal) == new
            && keptBefore.isEmpty != hasEarlier && isForUnlisted(proposal.names) == isUnlisted
            && rulesNote(proposal.names) == rulesNote
    }

    /// Asks again after a yes that did not count.
    private func settle(_ proposal: NamesProposal?, insteadOf shown: NamesProposal) {
        guard let proposal else { return phase = .ended }
        settle(proposal, note: isShown(proposal, instead: shown) ? .renewed : .changed)
    }

    private func settle(_ proposal: NamesProposal?, note: Note?) {
        ending = proposal.map(names(endedBy:)) ?? []
        new = proposal.map(marks(in:)) ?? NewInProposal()
        hasEarlier = !keptBefore.isEmpty
        isUnlisted = proposal.map { isForUnlisted($0.names) } ?? false
        rulesNote = proposal.flatMap { rulesNote($0.names) }
        phase = proposal.map { .asking($0, note) } ?? .nothingWaits
    }

    /// Nil when the phase already says why there is nothing to go on with.
    private func read() async -> NamesProposal?? {
        do {
            // What was read counts only for a connection that was there before
            // and after it.
            for _ in 0..<3 {
                let before = model.runtimeStates[profileID]?.attemptID
                let reading = try await service.read(for: profileID)
                if isClosed { return nil }
                guard model.runtimeStates[profileID]?.attemptID == before else { continue }
                (attempt, keptBefore) = (before, reading.kept)
                return .some(reading.waiting)
            }
            phase = .unavailable
            return nil
        } catch {
            phase = .unavailable
            return nil
        }
    }
}

enum NamesApprovalText {
    static let cardTitle = "Names and DNS servers"
    static let review = "Review…"
    static let takeBack = "Take Back…"
    static let checkAgain = "Check Again"
    static let takeBackAgain = "Take Back Again"
    static let approve = "Approve…"
    static let meaning = "A DNS server tells this Mac where to find a name, such as intranet.example.com. While this VPN is connected, this Mac asks the DNS servers below about these names and everything under them: intranet.example.com is under example.com. Other names are not affected."
    static let howToDecide = "Approve only names that belong to this VPN's organization, or that you added yourself. If you see any other name, choose Cancel and ask your VPN administrator."
    static let howToConfirm = "macOS then asks you to confirm: with Touch ID, your Mac password, or another way it offers, such as Apple Watch. The approval stays until you take it back. If the VPN asks for something else, Zeo asks you again."
    static let ending = "Some names that are approved now are missing from what this VPN asks for; they are last in the list. After you approve, they can stop working, at the latest with the next connection. "
        + "To keep them, cancel and add them first: choose Edit…, then Names under Routes and DNS, and reconnect this VPN."
    /// Before the yes. `changed` as for ``start(_:changed:)``.
    static func whenTheyStart(changed: Bool) -> String {
        "Names that do not work yet start right after you approve, if this connection allows it. "
            + (changed ? settingsChanged : "If not, they start with the next connection, which may ask you to sign in again.")
    }
    static let waiting = "This VPN has names that do not work until you approve them."
    static let waitingWithKept = "This VPN's names or DNS servers are not the ones you approved."
    static let takenBack = "You took back the approval of this VPN, so its names do not work until you approve them again."
    static let otherServer = "You approved these names and DNS servers before. This connection asks for them again."
    static let gateways = "The approval counts for all servers of this VPN in this list, with any of the keys in it."
    static let oneGateway = "The approval counts only for the server in this list, with any of the keys in it."
    static let gatewaysByRules = "The approval counts for all servers of this VPN in this list, as long as the certificate rules of its imported file stay the same."
    static let oneGatewayByRules = "The approval counts only for the server in this list, as long as the certificate rules of the VPN's imported file stay the same."
    static let anyServer = "The imported file does not say which name the server's certificate must have. Zeo then accepts any server with a server certificate from the authority in the file, and the approval counts for each of them that answers at an address in this list."
    static let notInFile = "The certificate rules in this list are not those of the imported file as it is now, so Zeo cannot say whether they name the server. They may accept any server with a certificate from one authority. Choose Cancel and reconnect the VPN: it then uses the file as it is now."
    static let unlisted = "The server and port in this list are not in this VPN's profile now. The approval counts for no other server. If you did not expect this, choose Cancel and ask your VPN administrator."
    static let newMark = "New"
    static let notTogether = "Everything in this list is in earlier approvals of yours. This connection asks for it again."
    static let covered = "An earlier approval with an end date covers these names. Approve them here once, so that they do not stop then."
    static let needsNewConnection = "The names or DNS servers of this VPN changed while it reconnected, and not all of its names work now. To see and approve what it asks for, disconnect it and connect it again."
    static let inUse = "The names work now, with an earlier approval that has an end date. Approve them here once, so that they do not stop then."
    static let unreadable = "The helper did not say what is approved for this VPN. If this stays so, take the approval back, reconnect and approve again."
    static let reconnect = "Reconnect this VPN to use the names."
    static let starting = "Your approval is saved. The names are starting now."
    static let didNotStart = "The names could not start in this connection."
    static let couldNotStart = didNotStart + " They start with the next one."
    /// In place of any promise about the next connection.
    static let settingsChanged = "The settings of this VPN changed since it connected."
    static let heldElsewhere = "The names did not start: another VPN uses them, or the DNS entry of an earlier connection is not gone yet. Disconnect the VPN that uses these names, if there is one. Then reconnect this one."
    static let needsNewApproval = "The names did not start, because this VPN needs another approval now. Choose Review… on its page when it asks."
    static let cleaningUp = "The approval is gone. The helper has not confirmed yet that the names are gone too."
    static let takeBackFailed = "The helper did not confirm that the approval is gone."
    static let takeBackMeaning = "Every approval of this VPN ends, and its names stop working, also while it is connected. The VPN itself stays connected. To use the names again, approve them again and reconnect this VPN."
    static let nothingWaits = "This VPN does not ask for an approval now. Connect it, or close this window if its names already work."
    static let ended = "Nothing was approved, because this VPN does not ask for it now. Once it is connected again, choose Review… to see whether it still asks."
    static let unavailable = "The helper did not answer, so nothing was approved. Try again."
    static let unknown = "The helper did not answer, so it is not known whether the approval counts. This VPN's page shows it once the helper answers."

    /// What is new, whatever the VPN asks for, a sentence for each place it
    /// comes from. The profile is first: another program can have changed it.
    static func new(_ new: NewInProposal, hasEarlier: Bool, isInUse: Bool) -> [String] {
        func list(_ kinds: [NewInProposal.Kind]) -> String {
            kinds.map(\.rawValue).formatted(.list(type: .and).locale(Locale(identifier: "en_US")))
        }
        guard !new.isEmpty else { return hasEarlier && !isInUse ? [notTogether] : [] }
        var lines: [String] = []
        if !new.inProfile.isEmpty {
            lines.append("The profile of this VPN has \(list(new.inProfile)) that you did not approve before, marked “New”. If you did not add or trust them, choose Cancel.")
        }
        if !new.elsewhere.isEmpty {
            lines.append("This connection \(lines.isEmpty ? "" : "also ")asks for \(list(new.elsewhere)) that you did not approve before and that are not in the profile now, marked “New”. If you did not expect this, ask your VPN administrator first.")
        }
        return lines
    }

    static func rules(_ note: NamesApprovalReview.RulesNote) -> String {
        switch note {
        case .anyServer: anyServer
        case .notInFile: notInFile
        }
    }

    /// Nil when the helper named no servers.
    static func scope(_ names: ApprovedNames) -> String? {
        switch (names.gateways.count, names.rules.isEmpty) {
        case (0, _): nil
        case (1, true): oneGateway
        case (1, false): oneGatewayByRules
        case (_, true): gateways
        case (_, false): gatewaysByRules
        }
    }

    static func title(_ vpnName: String) -> String { "Use these names with \(vpnName)?" }
    /// Completes "Zeo is trying to …".
    static func reason(_ vpnName: String) -> String { "approve the names and DNS servers of \(vpnName)" }
    static func takeBackTitle(_ vpnName: String) -> String { "Take back the approval for \(vpnName)?" }

    /// Nil when nothing is left to say. Never that the names work: the page
    /// shows that. `changed`: the next connection uses other settings, so
    /// nothing is said about its names.
    static func start(_ start: NamesStart, changed: Bool = false) -> String? {
        switch start {
        case .nextConnection where changed: settingsChanged
        case .ended(.failed) where changed, .ended(.held(nil)) where changed: didNotStart + " " + settingsChanged
        case .starting: starting
        case .ended(.configured), .superseded, .unknown: nil
        case .ended(.failed), .ended(.held(nil)): couldNotStart + " " + reconnect
        // A reconnect alone would not help: something else has to be approved.
        case .ended(.held(.notApproved)), .ended(.held(.approvalExpired)), .ended(.held(.approvalChanged)):
            needsNewApproval + (changed ? " " + settingsChanged : "")
        case .ended(.held(let hold?)) where changed: didNotStart + reason(hold) + " " + settingsChanged
        // While the other VPN is on, a reconnect ends the same way.
        case .ended(.held(.namesHeld)): heldElsewhere
        case .ended(.held(let hold?)): couldNotStart + reason(hold) + " " + reconnect
        case .nextConnection: reconnect
        }
    }

    private static func reason(_ hold: EngineNetworkReport.DNSHold) -> String {
        #if ZEOVPN_ROUTE_SLICE
        " The reason: " + RouteReportDisplay.reason(hold) + "."
        #else
        ""
        #endif
    }

    static func approved(_ proposal: NamesProposal, work: Bool, start: NamesStart? = nil, changed: Bool = false) -> String {
        switch start {
        case .starting?: return starting
        case .ended(.configured)?: return work ? "Approved. The names work now." : "Approved. This VPN's page shows which names work."
        case .superseded?: return "Approved. This VPN's page shows which names work."
        case .ended?: return start.flatMap { Self.start($0, changed: changed) } ?? ""
        case .nextConnection?, .unknown?, nil: break
        }
        guard proposal.isInUse else { return "Approved. " + (changed ? settingsChanged : reconnect) }
        return work ? "Approved. The names keep working." : "Approved. This approval has no end date."
    }

    static func note(_ note: NamesApprovalReview.Note) -> String {
        switch note {
        case .changed: "What this VPN asks for, or what you approved before, is different now, so nothing was approved. This is the new list."
        case .renewed: "The VPN asked again in the meantime, so nothing was approved. The list is the same: approve it once more."
        case .cancelled: "Not confirmed, so nothing was approved."
        case .notConfirmed: "macOS could not confirm that it is you, so nothing was approved."
        case .noPassword: "Your Mac account has no password, so macOS cannot confirm that it is you. Set one in System Settings, then try again."
        case .notSaved: "The helper could not save the approval, so nothing was approved. Try again."
        case .full: "The helper has no room for another approval, so nothing was approved. If this VPN already has approvals, choose Cancel, then Take Back… on its page, and approve again."
        case .noDialog: "macOS could not ask you to confirm, so nothing was approved. Try again."
        }
    }

    /// `work`: the names work at this moment. An earlier approval that covers
    /// them does not say so: another VPN can have them, or DNS can have failed.
    static func waiting(_ state: NamesApprovalState, work: Bool) -> String? {
        guard let waiting = state.waiting else { return nil }
        if waiting.isInUse { return work ? inUse : covered }
        return switch waiting.reason {
        case .first: Self.waiting
        case .takenBack: takenBack
        case .gateways: otherServer
        case .settings: waitingWithKept
        }
    }

    /// `isOnly`: with one approval there is nothing to tell apart.
    static func kept(_ approval: KeptNamesApproval, isOnly: Bool = true, calendar: Calendar = .current, locale: Locale = .current) -> String {
        var style = Date.FormatStyle(date: .abbreviated, time: .omitted, locale: locale, calendar: calendar)
        style.timeZone = calendar.timeZone
        let text = switch approval.term {
        case .since(let date): "Approved on \(date.formatted(style))"
        case .until(let date): "Approved until \(date.formatted(style))"
        }
        return isOnly || !approval.isCurrent ? text : text + ", for this connection"
    }
}
