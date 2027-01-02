import Observation
import Foundation
import OpenConnectEngine
import ProfileStore
import VPNCore

/// What the editor knows about the client certificate, in words. Only a
/// connection can show that a certificate is in use, so no text claims it.
enum CertificateStatus: Equatable, Sendable {
    case none
    /// A file was chosen. Import, or either save, still has to read it.
    case chosen(fileName: String, replacing: Bool)
    case imported
    case saved
    /// The saved certificate was removed in this editor.
    case removed

    var text: String {
        switch self {
        case .none: "No client certificate is selected."
        case .chosen(let name, let replacing):
            "\(name) is chosen but not imported yet. Enter its passphrase, then import it or save."
                + (replacing ? " Until then the current certificate stays." : "")
        case .imported: "The new certificate is imported. It is used for connections once you save this profile."
        case .saved: "A client certificate is saved with this profile."
        case .removed: "The client certificate is removed once you save this profile."
        }
    }
}

/// What the Return key does in the editor.
enum ProfileEditorReturnAction: Equatable, Sendable {
    case importCertificate
    case showCertificateDetails
    case saveAndConnect
    case save
}

/// An editor the model knows about without keeping it.
struct OpenEditor {
    weak var editor: ProfileEditor?
}

/// The editor for one create or edit. The draft is kept exactly as typed
/// until a save succeeds.
@MainActor @Observable
final class ProfileEditor {
    /// Becomes an edit once a new profile was saved while the editor stays open.
    private(set) var mode: ProfileEditorMode
    /// The ID a new profile gets, the same for every try to save it.
    private let newID = ProfileID()
    /// Names the profile as it was opened, ready to show.
    private(set) var title: String
    var draft: ProfileDraft
    /// Not part of the profile: saved right after it, in the preferences file.
    var reconnectAutomatically: Bool
    /// A write of the option failed and may still be on disk, so what the
    /// model reads back does not prove it: the next save writes again.
    private var reconnectOptionUnconfirmed = false
    /// Saved like the option above.
    var connectAtLogin: Bool
    private var connectAtLoginUnconfirmed = false
    /// As typed; empty means the default. Saved like the option above.
    private var menuBarLabelText: String
    private var menuBarLabelUnconfirmed = false
    private(set) var fieldErrors: [ProfileField: ProfileFieldError] = [:]
    private(set) var formMessage: UIMessage?
    private(set) var saving = false
    private(set) var importing = false
    private(set) var importedIdentities: Set<ClientIdentityID> = []
    /// A chosen certificate file that was not imported yet. It is kept when an
    /// import fails, so only the passphrase is typed again.
    private(set) var pendingCertificateFile: URL?
    /// Details read in this editor, by certificate. A saved certificate's
    /// stored details come from the model.
    private var detailsRead: [ClientIdentityID: CertificateCardDisplay.Details] = [:]
    /// The user asked for the details, which needs the passphrase.
    private var detailsRequested = false
    private var savedIdentity: ClientIdentityID?
    /// The question about the server's key, while a save waits for its answer.
    private(set) var serverKeyQuestion: ServerKeyQuestion?
    @ObservationIgnored private var serverKeyAnswer: CheckedContinuation<Bool, Never>?
    /// The look at the server, while one runs.
    private var serverKeyLook: Task<Result<ServerKeyReport, ServerKeyLookFailure>, Never>?
    /// The stored profile this editor started from; nil for a new one.
    @ObservationIgnored private let openedProfile: VPNProfile?
    /// The stored profile has pins, or had them when the editor opened. Also
    /// set for a stored profile that could not be read then.
    private var hasHadPins = false
    /// Off when the editor opened or last saved: these rows stay in the list
    /// when switched on, also when the VPN does not report them now.
    private var savedLeftOutRoutes: Set<IPPrefix> = []
    private var savedAddedNames: Set<DNSDomain> = []
    private var savedServers: [IPAddressLiteral] = []
    private var savedAddedRoutes: Set<IPPrefix> = []
    private var savedGatewaySwitches = [true, true]
    @ObservationIgnored private var discarded = false
    /// Ends the store call that checks a certificate file, while one runs.
    @ObservationIgnored private var cancelCertificateCheck: (() -> Void)?
    /// A throwing write may already have installed a catalog referencing
    /// these IDs. The store's unsavedImports protects them until restart,
    /// when the on-disk catalog and startup sweep decide their ownership.
    @ObservationIgnored private var uncertainImports: Set<ClientIdentityID> = []
    @ObservationIgnored let model: AppModel
    /// The networks the Mac was on when the editor opened.
    @ObservationIgnored let attachedNetworks: [IPPrefix]
    /// Then an OpenVPN profile comes only from a file.
    var importsOpenVPN: Bool { model.importsOpenVPN }
    /// What the import of the edited profile holds. Only a new file changes it.
    var openVPNImport: OpenVPNProfileDisplay? {
        guard case .edit(let id) = mode, draft.backend == .openVPN else { return nil }
        return model.openVPNDisplay(id)
    }
    /// What the fields held when the editor opened or last saved the profile.
    private var baseline: Fields?
    /// Names this editor's server list in a drag, so a row dragged from
    /// another editor or from an older list is refused.
    @ObservationIgnored private let dragID = UUID()
    /// Advanced whenever a server is added, removed or moved.
    private(set) var endpointRevision: UInt64 = 0

    /// `preset` is the protocol a new profile starts with; an edit ignores it.
    init(model: AppModel, mode: ProfileEditorMode, preset: OpenConnectProtocol? = nil) {
        self.model = model
        self.mode = mode
        attachedNetworks = model.dependencies.attachedNetworks()
        if case .edit(let id) = mode, let profile = model.profiles.first(where: { $0.id == id }) {
            openedProfile = profile
            hasHadPins = profile.backendExtension != nil
            draft = ProfileDraft(profile)
            reconnectAutomatically = model.localPreferences?.reconnectAutomatically(id) ?? false
            connectAtLogin = model.localPreferences?.connectAtLogin(id) ?? false
            menuBarLabelText = model.storedMenuBarLabels[id] ?? ""
            title = "Edit " + DisplayText.sanitize(profile.displayName)
        } else {
            openedProfile = nil
            if case .edit = mode { hasHadPins = true }
            var new = ProfileDraft()
            if let preset, mode == .create {
                var settings = OpenConnectDraft()
                settings.engineProtocol = preset
                new.openConnect = settings
            }
            draft = new
            menuBarLabelText = ""
            reconnectAutomatically = false
            connectAtLogin = false
            title = mode == .create ? "New VPN" : "Edit VPN"
        }
        savedIdentity = draft.openConnect?.clientIdentityID
        savedLeftOutRoutes = draft.leftOutRoutes
        savedAddedRoutes = draft.addedRoutes
        savedAddedNames = draft.addedNames
        savedServers = draft.dnsServers
        savedGatewaySwitches = gatewaySwitches
        baseline = fields
        if case .edit(let id) = mode { model.reconnect.withdrawLoginStart(id) }
        model.openEditors.removeAll { $0.editor == nil }
        model.openEditors.append(OpenEditor(editor: self))
    }

    /// Whether a save from here could still write this profile. A new profile
    /// that is being saved has no ID here yet, so it counts as any.
    func mayWrite(_ id: ProfileID) -> Bool {
        guard !discarded || saving else { return false }
        return mode == .edit(id) || mode == .create && saving
    }

    /// The saved profile; nil until a new one was saved.
    var profileID: ProfileID? {
        if case .edit(let id) = mode { return id }
        return nil
    }

    private struct Fields: Equatable {
        var draft: ProfileDraft
        var reconnectAutomatically: Bool
        var connectAtLogin: Bool
        var menuBarLabel: String
    }

    private var fields: Fields {
        Fields(
            draft: draft, reconnectAutomatically: reconnectAutomatically, connectAtLogin: connectAtLogin,
            menuBarLabel: menuBarLabelText
        )
    }

    /// Hidden where the app could not tell a login from any other start.
    var offersConnectAtLogin: Bool { model.connectAtLoginIsOffered }

    /// Without the login item there is no start at login to connect after.
    var canChangeConnectAtLogin: Bool { model.loginItemStatus == .on }

    /// Quitting now would lose something. An open passphrase entry counts,
    /// because what is typed there stays in the view.
    var hasUnsavedChanges: Bool {
        saving || importing || pendingCertificateFile != nil || !importedIdentities.isEmpty || asksForDetails
            || reconnectOptionUnconfirmed || connectAtLoginUnconfirmed || menuBarLabelUnconfirmed || fields != baseline
    }

    /// Ordinary edits apply on the next attempt; changing the client identity
    /// is refused until the current attempt ends.
    var appliesOnNextConnect: Bool {
        guard case .edit(let id) = mode else { return false }
        return model.runtimeStates[id]?.attemptID != nil
    }

    /// Save and connect is offered only while the profile has no attempt.
    var offersSaveAndConnect: Bool { !appliesOnNextConnect }

    /// An OpenConnect profile whose settings were never configured.
    var needsConfiguration: Bool { draft.backend == .openConnect && draft.openConnect == nil }

    /// The footer's count of marked fields.
    var fieldErrorSummary: String? {
        switch fieldErrors.count {
        case 0: nil
        case 1: "1 field needs fixing"
        case let count: "\(count) fields need fixing"
        }
    }

    func configureOpenConnect() {
        guard needsConfiguration else { return }
        draft.openConnect = OpenConnectDraft()
    }

    // MARK: Field edits

    /// The name as typed.
    var typedName: String {
        get { draft.displayName }
        set { edit(.displayName) { $0.displayName = newValue } }
    }

    var typedMenuBarLabel: String {
        get { menuBarLabelText }
        set {
            menuBarLabelText = newValue
            recheck(marking: .menuBarLabel)
        }
    }

    /// The letter this profile gets while the field is empty; nil when its
    /// name has none that is free.
    var defaultMenuBarLabel: String? {
        let stored = model.storedMenuBarLabels
        var own = ProfileID()
        if case .edit(let id) = mode { own = id }
        let draft = MenuBarLabels.Profile(id: own, name: draft.displayName)
        var profiles = model.profiles.map {
            $0.id == own ? draft : MenuBarLabels.Profile(id: $0.id, name: $0.displayName, stored: stored[$0.id])
        }
        if !profiles.contains(where: { $0.id == own }) { profiles.append(draft) }
        return MenuBarLabels.effective(profiles)[own]
    }

    /// The letter as the icon will show it.
    var menuBarLabelPreview: String? { ProfileLabel.normalized(menuBarLabelText) ?? defaultMenuBarLabel }

    private var menuBarLabelError: ProfileFieldError? {
        guard !menuBarLabelText.allSatisfy(\.isWhitespace) else { return nil }
        guard let label = ProfileLabel.normalized(menuBarLabelText) else { return .invalidMenuBarLabel }
        let stored = model.storedMenuBarLabels
        guard let holder = model.profiles.first(where: { mode != .edit($0.id) && stored[$0.id] == label }) else { return nil }
        return .menuBarLabelInUse(name: DisplayText.sanitize(holder.displayName))
    }

    private func currentErrors() -> [ProfileField: ProfileFieldError] {
        // A missing pin that the save will ask about is no error.
        let checked = pinSource == .look ? Self.settingPin(Self.placeholderPin, in: draft) : draft
        var errors = ProfileDraftValidator.validate(checked).errors
        errors[.menuBarLabel] = menuBarLabelError
        return errors
    }

    /// Applies one typed change and marks its field if the value is invalid.
    /// Other fields stay unmarked until they are edited or saved.
    func edit(_ field: ProfileField?, _ change: (inout ProfileDraft) -> Void) {
        change(&draft)
        recheck(marking: field)
    }

    /// Recomputes the errors of the fields already marked, plus `field`. An
    /// edit can create or resolve a repeat on another row of the same list.
    private func recheck(marking field: ProfileField? = nil) {
        var marked = Set(fieldErrors.keys)
        if let field { marked.insert(field) }
        fieldErrors = currentErrors().filter { key, error in
            if marked.contains(key) { return true }
            switch error {
            case .duplicateEndpoint: return field?.endpointRow != nil
            case .duplicateServerPin: return field?.pinRow != nil
            default: return false
            }
        }
    }

    /// Follows rows to their new positions, then recomputes the marked
    /// errors. `newField` returns nil for a field whose row is gone.
    private func reindexErrors(_ newField: (ProfileField) -> ProfileField?) {
        let marked = Set(fieldErrors.keys.compactMap(newField))
        let showsEndpointErrors = fieldErrors.keys.contains { $0.endpointRow != nil }
        let showsPinErrors = fieldErrors.keys.contains { $0.pinRow != nil }
        fieldErrors = currentErrors().filter { key, error in
            switch error {
            case .duplicateEndpoint: showsEndpointErrors
            case .duplicateServerPin: showsPinErrors
            default: marked.contains(key)
            }
        }
    }

    // MARK: Routes

    /// A new profile has reported nothing yet. A build that cannot leave
    /// routes out shows the tab only for a profile that has changed some.
    var tabs: [ProfileEditorTab] {
        guard case .edit = mode, draft.backend == .openConnect || importsOpenVPN,
              LeftOutRoutesDisplay.isAvailable || !savedLeftOutRoutes.isEmpty || !draft.leftOutRoutes.isEmpty
              || !savedAddedRoutes.isEmpty || !draft.addedRoutes.isEmpty
              || !savedAddedNames.isEmpty || !draft.addedNames.isEmpty || !savedServers.isEmpty || !draft.dnsServers.isEmpty
              || (savedGatewaySwitches + gatewaySwitches).contains(false)
        else { return [.general, .signInAndTrust, .checks] }
        return [.general, .signInAndTrust, .routes, .checks]
    }

    private var gatewaySwitches: [Bool] { [draft.usesGatewayRoutes, draft.usesGatewayNames] }

    /// Shown where it has an effect, or where it is off.
    func showsGatewaySwitch(isOn: Bool) -> Bool { LeftOutRoutesDisplay.isAvailable || !isOn }

    var usesGatewayRoutes: Bool {
        get { draft.usesGatewayRoutes }
        set { edit(nil) { $0.usesGatewayRoutes = newValue } }
    }

    var usesGatewayNames: Bool {
        get { draft.usesGatewayNames }
        set { edit(nil) { $0.usesGatewayNames = newValue } }
    }

    var routesDisplay: LeftOutRoutesDisplay {
        var reported: ReportedNetwork?
        if case .edit(let id) = mode { reported = model.reportedNetworks[id] }
        return .init(reported: reported, shown: savedLeftOutRoutes, leftOut: draft.leftOutRoutes, added: draft.addedRoutes,
                     servers: draft.dnsServers, usesGatewayRoutes: draft.usesGatewayRoutes, usesDNS: draft.usesGatewayNames || !draft.addedNames.isEmpty)
    }

    func setCarried(_ carried: Bool, _ route: IPPrefix) {
        edit(.leftOutRoutes) {
            if carried { $0.leftOutRoutes.remove(route) } else { $0.leftOutRoutes.insert(route) }
            // Off means off: the same route is not asked for as well.
            if !carried { $0.addedRoutes.remove(route) }
        }
    }

    /// Typing takes the mark away; Add and Save judge what is there.
    var typedRoute: String {
        get { draft.newRoute }
        set {
            draft.newRoute = newValue
            fieldErrors[.newRoute] = nil
        }
    }

    /// Adds the typed route to the draft, or marks what is wrong with it.
    func addTypedRoute() {
        let error: ProfileFieldError? = if let typed = IPPrefix.typed(draft.newRoute) {
            if !typed.isExact { .routeHasHostBits(typed.prefix) }
            else if !NetworkPolicy.canAdd(typed.prefix) { .unsupportedRoute }
            else if draft.addedRoutes.contains(typed.prefix) { .routeAlreadyAdded }
            else if draft.leftOutRoutes.contains(typed.prefix) { .routeIsOff }
            else if draft.addedRoutes.count >= NetworkPolicy.maximumIncludedRoutes { .tooManyAddedRoutes }
            else { nil }
        } else { .invalidRoute }
        if error == nil, let typed = IPPrefix.typed(draft.newRoute) {
            draft.addedRoutes.insert(typed.prefix)
            draft.newRoute = ""
        }
        fieldErrors[.newRoute] = error
    }

    func removeAddedRoute(_ route: IPPrefix) {
        draft.addedRoutes.remove(route)
        // The typed one may have been refused because of it.
        fieldErrors[.newRoute] = nil
    }

    // MARK: Names

    /// What changed since the profile was saved, so that its DNS approval may
    /// not cover it. The editor does not read the approval itself.
    var hasNewNames: Bool { LeftOutRoutesDisplay.isAvailable && !draft.addedNames.isSubset(of: savedAddedNames) }
    /// Not while this VPN answers no names anyway.
    var hasChangedServers: Bool {
        LeftOutRoutesDisplay.isAvailable && Set(draft.dnsServers) != Set(savedServers) && (draft.usesGatewayNames || !draft.addedNames.isEmpty)
    }
    /// The VPN's own names were switched off here, and others stay.
    var leavesOutNamesNewly: Bool {
        LeftOutRoutesDisplay.isAvailable && !draft.usesGatewayNames && savedGatewaySwitches[1] && !draft.addedNames.isEmpty
    }

    /// In alphabetical order.
    var addedNames: [DNSDomain] { draft.addedNames.sorted { $0.rawValue < $1.rawValue } }

    /// As `typedRoute`, for one more name.
    var typedDomain: String {
        get { draft.newName }
        set {
            draft.newName = newValue
            fieldErrors[.newName] = nil
        }
    }

    /// The tab that its view shows first.
    @ObservationIgnored var opensAt = ProfileEditorTab.general
    /// On the Routes and DNS tab: at the names, not at the top.
    @ObservationIgnored var opensAtNames = false

    /// Adds the typed name to the draft, or marks what is wrong with it.
    func addTypedDomain() {
        let typed = DNSDomain.typed(draft.newName)
        let error: ProfileFieldError? = if let typed {
            if !NetworkPolicy.canAnswer(typed) { .unsupportedName }
            else if draft.addedNames.contains(typed) { .nameAlreadyAdded }
            else if draft.addedNames.count >= NetworkPolicy.maximumExtraDomains { .tooManyAddedNames }
            else { nil }
        } else { .invalidName }
        if error == nil, let typed {
            draft.addedNames.insert(typed)
            draft.newName = ""
        }
        fieldErrors[.newName] = error
    }

    /// Names that the gateway's list offers, already checked there.
    func addOffered(_ names: [DNSDomain]) {
        guard !names.isEmpty, names.allSatisfy(OfferedNamesDisplay.canAdd),
              draft.addedNames.union(names).count <= NetworkPolicy.maximumExtraDomains else { return }
        draft.addedNames.formUnion(names)
        // The typed one may be among them.
        fieldErrors[.newName] = nil
    }

    func removeAddedName(_ name: DNSDomain) {
        draft.addedNames.remove(name)
        // The typed one may have been refused because of it.
        fieldErrors[.newName] = nil
    }

    // MARK: DNS servers

    /// As `typedRoute`, for one more DNS server.
    var typedServer: String {
        get { draft.newServer }
        set {
            draft.newServer = newValue
            fieldErrors[.newServer] = nil
        }
    }

    /// Adds the typed server at the end of the draft's list, or marks what is
    /// wrong with it.
    func addTypedServer() {
        let typed = IPAddressLiteral(rawValue: draft.newServer.split(separator: " ").joined(separator: " "))
        let error: ProfileFieldError? = if let typed {
            if !NetworkPolicy.canAsk(typed) { .unsupportedServer }
            else if draft.dnsServers.contains(typed) { .serverAlreadyAdded }
            else if draft.dnsServers.count >= NetworkPolicy.maximumDNSServers { .tooManyServers }
            else { nil }
        } else { .invalidServer }
        if error == nil, let typed {
            draft.dnsServers.append(typed)
            draft.newServer = ""
        }
        fieldErrors[.newServer] = error
    }

    func removeServer(_ server: IPAddressLiteral) {
        draft.dnsServers.removeAll { $0 == server }
        // The typed one may have been refused because of it.
        fieldErrors[.newServer] = nil
    }

    /// A running connection keeps the routes and DNS settings it started with.
    var routesNeedNewConnection: Bool { LeftOutRoutesDisplay.isAvailable && appliesOnNextConnect }

    // MARK: Client certificate

    /// A chosen file belongs only to an AnyConnect profile.
    private var hasPendingCertificate: Bool {
        pendingCertificateFile != nil && draft.backend == .openConnect && draft.openConnect?.engineProtocol == .anyConnect
    }

    var certificateStatus: CertificateStatus {
        let selected = draft.openConnect?.clientIdentityID
        if let file = pendingCertificateFile {
            return .chosen(fileName: DisplayText.sanitize(file.lastPathComponent), replacing: selected != nil)
        }
        guard let selected else { return savedIdentity == nil ? .none : .removed }
        return selected == savedIdentity ? .saved : .imported
    }

    var certificateCard: CertificateCardDisplay {
        CertificateCardDisplay(
            status: certificateStatus, details: draftDetails,
            now: model.certificateNow, calendar: model.certificateCalendar()
        )
    }

    private var draftDetails: CertificateCardDisplay.Details? {
        guard let identity = draft.openConnect?.clientIdentityID else { return nil }
        return detailsRead[identity] ?? model.certificateDetails[identity].map { .known($0) } ?? .missing
    }

    /// Whether the passphrase entry of Show details is open.
    var asksForDetails: Bool { detailsRequested && certificateCard.offersDetails }

    func requestCertificateDetails() {
        guard !saving, !importing, !discarded, certificateCard.offersDetails else { return }
        formMessage = nil
        detailsRequested = true
    }

    func cancelCertificateDetails() { detailsRequested = false }

    /// Reads the details of the selected certificate's copy. This needs no
    /// Save and leaves a connection that uses the certificate alone. It counts
    /// as an import while it runs, so nothing else changes the draft.
    /// `passphrase` is used as in ``importPendingCertificate(passphrase:)``.
    @discardableResult
    func showCertificateDetails(passphrase: @MainActor () -> SecretBytes?) -> Task<Void, Never>? {
        guard !saving, !importing, !discarded, asksForDetails,
              let identity = draft.openConnect?.clientIdentityID else { return nil }
        if let block = model.profileEditingBlock {
            formMessage = .profileEditingBlocked(block)
            return nil
        }
        guard let passphrase = passphrase() else {
            importEntryTooLong()
            return nil
        }
        importing = true
        formMessage = nil
        let handoff = SecretHandoff(passphrase)
        return Task { await readDetails(of: identity, handoff) }
    }

    private func readDetails(of identity: ClientIdentityID, _ handoff: SecretHandoff) async {
        defer { importing = false }
        do {
            let store = model.profileStore
            let result = try await checking(handoff) { try await store.readDetails(of: identity, passphrase: $0) }
            if case .saved = result { await model.reloadCertificateDetails() }
            guard !discarded, draft.openConnect?.clientIdentityID == identity else { return }
            detailsRead[identity] = switch result {
            case .saved(let details): .known(details)
            case .notSaved(let details): .notSaved(details)
            case .unreadable: .unreadable
            }
            detailsRequested = false
            draftCertificateChanged()
        } catch is CancellationError {
            // Asked for; there is nothing to report.
        } catch let error as ClientIdentityError {
            if !discarded { formMessage = .clientIdentity(error) }
        } catch let error as ProfileStoreError {
            if !discarded { formMessage = .profileStore(error) }
        } catch {
            if !discarded { formMessage = .unexpected }
        }
    }

    /// Lets the model's timer cover a certificate no saved profile has.
    private func draftCertificateChanged() {
        switch draftDetails {
        case .known(let details)?, .notSaved(let details)?: model.setDraftCertificateExpiry(details.expires)
        case .missing?, .unreadable?, nil: model.setDraftCertificateExpiry(nil)
        }
    }

    /// Return imports a chosen file while its passphrase field is showing.
    /// Elsewhere it saves, and a save imports the file first.
    func returnAction(on tab: ProfileEditorTab) -> ProfileEditorReturnAction {
        if hasPendingCertificate, tab == .signInAndTrust { return .importCertificate }
        if asksForDetails, tab == .signInAndTrust { return .showCertificateDetails }
        return offersSaveAndConnect ? .saveAndConnect : .save
    }

    func chooseCertificateFile(_ file: URL) {
        guard !saving, !importing, !discarded else { return }
        pendingCertificateFile = file
        detailsRequested = false
        formMessage = nil
    }

    func cancelCertificateImport() { pendingCertificateFile = nil }

    /// The engine and the protocol stay fixed while a chosen file waits, so
    /// switching to a type without certificates cannot drop it unnoticed.
    var typeIsLocked: Bool { hasPendingCertificate || saving || importing }

    /// Imports the chosen file without saving the profile. The import is
    /// claimed before this returns, so a second call for the same key press
    /// does nothing.
    ///
    /// `passphrase` empties the secure field into one secret, or returns nil if
    /// the entry is too long. It is called at most once, only for an import
    /// that starts, and never stored: the entry belongs to the view.
    @discardableResult
    func importPendingCertificate(passphrase: @MainActor () -> SecretBytes?) -> Task<Bool, Never>? {
        saving ? nil : startChosenImport(passphrase)
    }

    /// The task's value is true once the chosen file is this draft's
    /// certificate. A failure keeps the file and the previous certificate,
    /// with the reason; nil means that no import was started.
    private func startChosenImport(_ takePassphrase: @MainActor () -> SecretBytes?) -> Task<Bool, Never>? {
        guard !importing, !discarded, hasPendingCertificate, let file = pendingCertificateFile else { return nil }
        if let block = model.profileEditingBlock {
            formMessage = .profileEditingBlocked(block)
            return nil
        }
        guard let passphrase = takePassphrase() else {
            importEntryTooLong()
            return nil
        }
        importing = true
        formMessage = nil
        let handoff = SecretHandoff(passphrase)
        return Task {
            guard await runImport(from: file, handoff) else { return false }
            pendingCertificateFile = nil
            return true
        }
    }

    /// The task owns the passphrase, never an observable editor property.
    @discardableResult
    func importClientIdentity(from source: URL, passphrase: consuming SecretBytes) -> Task<Void, Never>? {
        guard !saving, !importing, !discarded,
              draft.openConnect?.engineProtocol == .anyConnect else {
            _ = consume passphrase
            return nil
        }
        if let block = model.profileEditingBlock {
            formMessage = .profileEditingBlocked(block)
            _ = consume passphrase
            return nil
        }
        importing = true
        formMessage = nil
        let handoff = SecretHandoff(passphrase)
        return Task { _ = await runImport(from: source, handoff) }
    }

    /// Runs one store call that checks a certificate file, so that ``discard()``
    /// can end the check without ending the save it may be part of.
    private func checking<Result: Sendable>(
        _ handoff: SecretHandoff, _ call: @escaping @Sendable (borrowing SecretBytes) async throws -> Result
    ) async throws -> Result {
        guard !discarded else { throw CancellationError() }
        let work = Task {
            guard let secret = handoff.take() else { throw CancellationError() }
            return try await call(secret)
        }
        cancelCertificateCheck = { work.cancel() }
        defer { cancelCertificateCheck = nil }
        return try await withTaskCancellationHandler { try await work.value } onCancel: { work.cancel() }
    }

    /// Reads and validates one file. `importing` is already set by the caller.
    private func runImport(from source: URL, _ handoff: SecretHandoff) async -> Bool {
        defer { importing = false }
        let access = source.startAccessingSecurityScopedResource()
        defer { if access { source.stopAccessingSecurityScopedResource() } }
        do {
            let store = model.profileStore
            let imported = try await checking(handoff) { try await store.importClientIdentity(from: source, passphrase: $0) }
            let identity = imported.id
            guard !discarded, draft.backend == .openConnect, draft.openConnect?.engineProtocol == .anyConnect else {
                await model.discardClientIdentity(identity)
                return false
            }
            let previous = draft.openConnect?.clientIdentityID
            importedIdentities.insert(identity)
            draft.openConnect?.clientIdentityID = identity
            switch imported.details {
            case .saved(let details): detailsRead[identity] = .known(details)
            case .unreadable: detailsRead[identity] = .unreadable
            // Not stored with the copy, so Show details is offered to try again.
            case .notSaved: break
            }
            detailsRequested = false
            draftCertificateChanged()
            if let previous, importedIdentities.remove(previous) != nil {
                await discardImport(previous)
            }
            return true
        } catch is CancellationError {
            // Asked for; there is nothing to report.
        } catch let error as ClientIdentityError {
            if !discarded { formMessage = .clientIdentity(error) }
        } catch let error as ProfileStoreError {
            if !discarded { formMessage = .profileStore(error) }
        } catch {
            if !discarded { formMessage = .unexpected }
        }
        return false
    }

    func removeDraftIdentity() async {
        let previous = draft.openConnect?.clientIdentityID
        draft.openConnect?.clientIdentityID = nil
        detailsRequested = false
        draftCertificateChanged()
        recheck()
        if let previous, importedIdentities.remove(previous) != nil {
            await discardImport(previous)
        }
    }

    func discard() async {
        discarded = true
        cancelServerKeyLook()
        cancelCertificateCheck?()
        model.setDraftCertificateExpiry(nil)
        pendingCertificateFile = nil
        // A save may already be persisting this ID. Let its outcome settle
        // before discarding copies, so dismissal cannot delete a saved file.
        guard !saving else { return }
        await discardOwnedImports()
    }

    private func discardOwnedImports() async {
        let identities = importedIdentities
        importedIdentities.removeAll()
        for identity in identities { await discardImport(identity) }
    }

    private func discardImport(_ identity: ClientIdentityID) async {
        guard !uncertainImports.contains(identity) else { return }
        await model.discardClientIdentity(identity)
    }

    var systemActions: any SystemActions { model.dependencies.systemActions }

    func pickerFailed() { formMessage = .unexpected }

    func importEntryTooLong() { formMessage = .clientIdentity(.passphraseTooLong) }

    func addEndpoint() {
        draft.endpoints.append(ProfileDraft.Endpoint())
        endpointRevision &+= 1
        recheck()
    }

    func removeEndpoint(at index: Int) {
        guard draft.endpoints.indices.contains(index) else { return }
        draft.endpoints.remove(at: index)
        endpointRevision &+= 1
        // Row errors are keyed by index, so they follow their rows.
        reindexErrors { $0.movingEndpointRow { $0 == index ? nil : $0 > index ? $0 - 1 : $0 } }
    }

    /// Moves a server so that it ends up at `destination`. The order is the
    /// order the servers are tried in.
    func moveEndpoint(from source: Int, to destination: Int) {
        guard source != destination, draft.endpoints.indices.contains(source),
              draft.endpoints.indices.contains(destination) else { return }
        var endpoints = draft.endpoints
        endpoints.insert(endpoints.remove(at: source), at: destination)
        draft.endpoints = endpoints
        endpointRevision &+= 1
        reindexErrors {
            $0.movingEndpointRow { row in
                if row == source { return destination }
                if source < row, row <= destination { return row - 1 }
                if destination <= row, row < source { return row + 1 }
                return row
            }
        }
    }

    /// Describes a dragged server row: this editor, its current list, the row.
    func endpointDragPayload(row: Int) -> String {
        "\(dragID.uuidString)/\(endpointRevision)/\(row)"
    }

    /// Moves a dropped row, or refuses anything this list did not offer.
    func dropEndpoint(_ payload: String, onto destination: Int) -> Bool {
        guard let source = draft.endpoints.indices.first(where: { endpointDragPayload(row: $0) == payload }),
              source != destination, draft.endpoints.indices.contains(destination) else { return false }
        moveEndpoint(from: source, to: destination)
        return true
    }

    func addPin() {
        guard let count = draft.openConnect?.serverPins.count,
              count < OpenConnectSettings.maximumServerPins else { return }
        draft.openConnect?.serverPins.append("")
        recheck()
    }

    func removePin(at index: Int) {
        guard draft.openConnect?.serverPins.indices.contains(index) == true else { return }
        draft.openConnect?.serverPins.remove(at: index)
        reindexErrors { $0.movingPinRow { $0 == index ? nil : $0 > index ? $0 - 1 : $0 } }
    }

    // MARK: Server key

    /// Which way the pin of this draft can come in.
    enum PinSource: Equatable, Sendable {
        /// Saving looks at the server and asks.
        case look
        /// Only typed pins count.
        case typed(TypedPinReason)
    }

    enum TypedPinReason: Equatable, Sendable {
        case pinEntered
        case severalServers
        case portal
        /// The saved profile had a pin: emptying the list is no way around the
        /// rules for a changed key.
        case hadPins
    }

    var pinSource: PinSource {
        guard let settings = draft.openConnect, settings.serverPins.allSatisfy({ $0.allSatisfy(\.isWhitespace) }) else {
            return .typed(.pinEntered)
        }
        if hasHadPins { return .typed(.hadPins) }
        if draft.endpoints.count != 1 { return .typed(.severalServers) }
        if settings.engineProtocol == .globalProtect, settings.gpEntry == .portal { return .typed(.portal) }
        return .look
    }

    var isLookingAtServer: Bool { serverKeyLook != nil }

    /// Ends the look or its question like Cancel; the draft stays.
    func cancelServerKeyLook() {
        serverKeyLook?.cancel()
        answerServerKeyQuestion(false)
    }

    /// Each question takes one answer.
    func answerServerKeyQuestion(_ approved: Bool) {
        serverKeyQuestion = nil
        serverKeyAnswer?.resume(returning: approved)
        serverKeyAnswer = nil
    }

    /// The draft with a pin that the user has just approved for it, or nil
    /// with the reason shown. The pin never enters the editor's own fields.
    private func draftWithApprovedPin(for purpose: ServerKeyQuestion.Purpose) async -> ProfileDraft? {
        let asked = draft
        guard let endpoint = ProfileDraftValidator.validate(Self.settingPin(Self.placeholderPin, in: asked)).endpoints?.first
        else { return nil }
        let look = Task { [model] in await model.dependencies.lookAtServerKey(endpoint) }
        serverKeyLook = look
        let result = await look.value
        serverKeyLook = nil
        guard !discarded else { return nil }
        let report: ServerKeyReport
        switch result {
        case .success(let seen): report = seen
        case .failure(.cancelled): return nil
        case .failure(let failure):
            formMessage = .serverKeyLook(failure)
            return nil
        }
        // A cancel can come after the look had its answer.
        guard !look.isCancelled, report.endpoint == endpoint else { return nil }
        let approved = await withCheckedContinuation { continuation in
            serverKeyAnswer = continuation
            serverKeyQuestion = ServerKeyQuestion(report: report, purpose: purpose)
        }
        // The approval is for the draft that was looked at, and no other.
        guard approved, !discarded, draft == asked else { return nil }
        return Self.settingPin(report.pin.rawValue, in: asked)
    }

    /// Stands for the missing pin while the rest of a draft is checked. A
    /// server's pin is only ever set from an approved report.
    private static let placeholderPin = "pin-sha256:" + String(repeating: "A", count: 43) + "="

    private static func settingPin(_ pin: String, in draft: ProfileDraft) -> ProfileDraft {
        var draft = draft
        draft.openConnect?.serverPins = [pin]
        return draft
    }

    // MARK: Saving

    /// Validates, imports a chosen certificate file, then saves. Returns true
    /// only when the profile was saved; a failed import saves nothing.
    /// `passphrase` is used as in ``importPendingCertificate(passphrase:)``.
    func save(passphrase: @MainActor () -> SecretBytes?) async -> Bool { await saveProfile(passphrase, for: .save) != nil }

    /// A saved profile and the connection attempt that follows its save.
    struct SavedConnection {
        let profileID: ProfileID
        /// Its value is nil when Connect was not available and nothing was started.
        let start: Task<AttemptStart?, Never>
    }

    /// Saves, then connects through the ordinary Connect once the settings
    /// check that the save restarted has finished. Returns nil when nothing
    /// was saved; the draft and its errors are then kept. An editor dismissed
    /// during the save connects nothing, although the profile may be saved.
    func saveAndConnect(passphrase: @MainActor () -> SecretBytes?) async -> SavedConnection? {
        guard offersSaveAndConnect, let saved = await saveProfile(passphrase, for: .connect), !discarded else { return nil }
        return SavedConnection(profileID: saved.id, start: Task { [model] in await model.connectOnceChecked(saved) })
    }

    /// Returns the exact profile this save wrote, or nil. Without a pin it
    /// first looks at the server and asks, before a certificate is imported.
    private func saveProfile(
        _ takePassphrase: @MainActor () -> SecretBytes?, for purpose: ServerKeyQuestion.Purpose
    ) async -> VPNProfile? {
        guard !saving, !importing, !discarded else { return nil }
        let looks = draft.backend == .openConnect && pinSource == .look
        fieldErrors = currentErrors()
        formMessage = nil
        guard fieldErrors.isEmpty else { return nil }
        if hasPendingCertificate, appliesOnNextConnect {
            // The save would be refused, so the passphrase stays in its field.
            formMessage = .certificateNeedsIdle
            return nil
        }
        saving = true
        defer { saving = false }
        var approvedDraft: ProfileDraft?
        if looks {
            guard let approved = await draftWithApprovedPin(for: purpose) else {
                if discarded { await discardOwnedImports() }
                return nil
            }
            approvedDraft = approved
        }
        if hasPendingCertificate {
            let imported = await startChosenImport(takePassphrase)?.value ?? false
            // Dismissed meanwhile: `discard` left the copies to this save.
            if discarded { await discardOwnedImports() }
            guard imported, !discarded else { return nil }
        }
        var stored: VPNProfile?
        // An approved pin is saved only with the settings it was approved for.
        // The import may have changed the certificate, nothing else.
        var saved = approvedDraft ?? draft
        saved.openConnect?.clientIdentityID = draft.openConnect?.clientIdentityID
        switch await model.save(saved, mode: mode, newID: newID, expecting: looks ? openedProfile : nil, onStored: { stored = $0 }) {
        case .saved:
            draft = saved
            if draft.backend == .openConnect { hasHadPins = true }
            // The persisted identity now belongs to the profile. Discard only
            // unused imports, including when another backend was selected.
            if draft.backend == .openConnect, let identity = draft.openConnect?.clientIdentityID {
                importedIdentities.remove(identity)
            }
            savedIdentity = draft.backend == .openConnect ? draft.openConnect?.clientIdentityID : nil
            baseline?.draft = draft
            savedLeftOutRoutes = draft.leftOutRoutes
            savedAddedRoutes = draft.addedRoutes
            savedAddedNames = draft.addedNames
            savedServers = draft.dnsServers
            savedGatewaySwitches = gatewaySwitches
            let unused = importedIdentities
            importedIdentities.removeAll()
            for identity in unused { await discardImport(identity) }
            if let stored, let refusal = await savePreferences(stored.id) {
                // The profile exists now, so the next Save must edit it.
                mode = .edit(stored.id)
                title = "Edit " + DisplayText.sanitize(stored.displayName)
                formMessage = refusal
                // Dismissed meanwhile: the profile's page shows it instead.
                if discarded { model.profileMessages[stored.id] = refusal }
                return nil
            }
            return stored
        case .invalid:
            if discarded { await discardOwnedImports() }
            fieldErrors = currentErrors()
            return nil
        case .failed(let message):
            if case .profileStore = message { uncertainImports.formUnion(importedIdentities) }
            if discarded { await discardOwnedImports() }
            formMessage = message
            return nil
        }
    }

    /// Saves what is kept beside the profile. One that fails does not keep the
    /// other from being saved.
    private func savePreferences(_ id: ProfileID) async -> UIMessage? {
        let refusals = [await saveReconnectOption(id), await saveConnectAtLogin(id), await saveMenuBarLabel(id)].compactMap { $0 }
        return refusals.count > 1 ? .several(refusals) : refusals.first
    }

    /// Like ``saveReconnectOption(_:)``.
    private func saveMenuBarLabel(_ id: ProfileID) async -> UIMessage? {
        let label = ProfileLabel.normalized(menuBarLabelText)
        let typed = menuBarLabelText
        guard menuBarLabelUnconfirmed || label != model.storedMenuBarLabels[id] else {
            baseline?.menuBarLabel = typed
            return nil
        }
        switch await model.setMenuBarLabel(label, for: id) {
        case nil:
            menuBarLabelUnconfirmed = false
            baseline?.menuBarLabel = typed
            return nil
        case .localPreferences(let error)?:
            if error == .newerVersion { menuBarLabelUnconfirmed = false }
            if case .labelInUse(let holder) = error {
                // Taken since the check at the start of this save.
                let name = model.profiles.first { $0.id == holder }?.displayName ?? "Another VPN"
                fieldErrors[.menuBarLabel] = .menuBarLabelInUse(name: DisplayText.sanitize(name))
            }
            return .menuBarLabelNotSaved(.localPreferences(error))
        case let failure?:
            menuBarLabelUnconfirmed = true
            return .menuBarLabelUnconfirmed(failure)
        }
    }

    /// Like ``saveReconnectOption(_:)``.
    private func saveConnectAtLogin(_ id: ProfileID) async -> UIMessage? {
        let chosen = connectAtLogin
        guard connectAtLoginUnconfirmed || chosen != (model.localPreferences?.connectAtLogin(id) ?? false) else {
            baseline?.connectAtLogin = chosen
            return nil
        }
        switch await model.setConnectAtLogin(chosen, for: id) {
        case nil:
            connectAtLoginUnconfirmed = false
            baseline?.connectAtLogin = chosen
            return nil
        case .localPreferences(let error)?:
            if error == .newerVersion { connectAtLoginUnconfirmed = false }
            return .connectAtLoginNotSaved(.localPreferences(error))
        case let failure?:
            connectAtLoginUnconfirmed = true
            return .connectAtLoginUnconfirmed(failure)
        }
    }

    /// Saves the option if it was changed or its last write is unconfirmed.
    /// Returns what to tell the user when that did not succeed.
    private func saveReconnectOption(_ id: ProfileID) async -> UIMessage? {
        let shown = model.localPreferences?.reconnectAutomatically(id) ?? false
        let chosen = reconnectAutomatically
        guard reconnectOptionUnconfirmed || chosen != shown else {
            baseline?.reconnectAutomatically = chosen
            return nil
        }
        switch await model.setReconnectAutomatically(chosen, for: id) {
        case nil:
            reconnectOptionUnconfirmed = false
            baseline?.reconnectAutomatically = chosen
            return nil
        case .localPreferences(let error)?:
            // Refused before anything was written. A newer file has also
            // replaced whatever an earlier write left behind.
            if error == .newerVersion { reconnectOptionUnconfirmed = false }
            return .reconnectOptionNotSaved(.localPreferences(error))
        case let failure?:
            reconnectOptionUnconfirmed = true
            return .reconnectOptionUnconfirmed(failure)
        }
    }
}
