import Foundation
import LocalAuthentication
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #4: the user's yes to a VPN's names and DNS servers.
@Suite("Approval of names", .timeLimit(.minutes(1)))
@MainActor
struct NamesApprovalTests {
    private actor Helper: NamesApprovalService {
        var proposal: NamesProposal?
        var record: KeptNamesApproval?
        var answer = NamesApprovalAnswer.approved
        var takeBackAnswer = NamesTakeBackAnswer.done
        var isSilent = false
        var isSupported = true
        /// It keeps the yes although its answer is lost.
        var savesSilently = false
        /// It has this approval after a yes, given by somebody else meanwhile.
        var savesInstead: KeptNamesApproval?
        /// It answers nothing more after a yes.
        var failsAfterApproval = false
        /// Runs inside each read.
        var whileReading: (@Sendable () async -> Void)?
        private(set) var approvals: [NamesProposal] = []
        private(set) var attempts: [AttemptID?] = []
        private(set) var takenBack: [ProfileID] = []

        init(_ proposal: NamesProposal?) { self.proposal = proposal }

        func set(_ change: @Sendable (isolated Helper) -> Void) { change(self) }

        func read(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesApprovalReading {
            if isSilent { throw NamesApprovalUnavailable() }
            let reading = NamesApprovalReading(waiting: proposal, kept: record.map { [$0] } ?? [], isSupported: isSupported)
            await whileReading?()
            return reading
        }

        func approve(_ proposal: NamesProposal, for profileID: ProfileID, attempt: AttemptID?, answer: NamesAnswerID, through coordinator: RuntimeCoordinator) async -> NamesApprovalAnswer {
            approvals.append(proposal)
            attempts.append(attempt)
            if [.approved, .starting].contains(self.answer) || savesSilently {
                record = KeptNamesApproval(names: proposal.names, term: .since(Date(timeIntervalSince1970: 1_798_700_000)))
                self.proposal = nil
            }
            if let savesInstead { record = savesInstead }
            if failsAfterApproval { isSilent = true }
            return self.answer
        }

        func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer {
            takenBack.append(profileID)
            if takeBackAnswer != .failed, takeBackAnswer != .notSupported { record = nil }
            return takeBackAnswer
        }
    }

    private final class Owner: OwnerConfirmation {
        var result = OwnerConfirmationResult.confirmed
        var reasons: [String] = []
        var cancels = 0
        /// Runs while the dialog is open.
        var whileOpen: (@MainActor () async -> Void)?

        func confirm(reason: String) async -> OwnerConfirmationResult {
            reasons.append(reason)
            await whileOpen?()
            return result
        }

        func cancel() { cancels += 1 }
    }

    private static func proposal(_ token: String = "a", added: [String] = ["dev.example.com"], inUse: Bool = false, reason: NamesProposal.Reason = .first,
                                 servers: [String] = ["192.0.2.53"], pushed: [String] = ["corp.example.com"], gateways: [VPNEndpoint] = [],
                                 keys: [ServerPin] = []) throws -> NamesProposal {
        NamesProposal(token: try #require(DNSProposalDigest(rawValue: String(repeating: token, count: 64))), names: ApprovedNames(
            servers: try servers.map { try #require(IPAddressLiteral(rawValue: $0)) },
            gatewayNames: try pushed.map { try #require(DNSDomain(rawValue: $0)) },
            addedNames: try added.map { try #require(DNSDomain(rawValue: $0)) }, gateways: gateways, keys: keys
        ), isInUse: inUse, reason: reason)
    }

    private struct Bench {
        let model: AppModel
        let profile: VPNProfile
        let helper: Helper
        let owner: Owner
        let base: URL
        let review: NamesApprovalReview
    }

    private static func bench(_ proposal: NamesProposal?) async throws -> Bench {
        let h = try await UIHarness.make(profiles: [UIFixtures.profile("Work VPN")], start: false)
        let helper = Helper(proposal), owner = Owner()
        var dependencies = h.model.dependencies
        dependencies.namesApproval = helper
        dependencies.ownerConfirmation = owner
        let model = AppModel(dependencies: dependencies).ignoringUnresponsiveHelper()
        await model.start()
        let profile = try #require(model.profiles.first)
        return Bench(model: model, profile: profile, helper: helper, owner: owner, base: h.base,
                     review: NamesApprovalReview(model: model, profile: profile))
    }

    @Test("a confirmed yes goes out once, for exactly what was shown")
    func approves() async throws {
        let shown = try Self.proposal()
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        #expect(b.review.phase == .asking(shown, nil) && b.owner.reasons.isEmpty)
        await b.review.approve()
        #expect(b.review.phase == .approved(shown))
        await b.review.approve()
        #expect(await b.helper.approvals == [shown])
        #expect(b.owner.reasons == ["approve the names and DNS servers of Work VPN"])
        #expect(b.model.namesApprovals[b.profile.id]?.kept.map(\.names) == [shown.names])
        #expect(b.model.namesApprovals[b.profile.id]?.waiting == nil)
    }

    @Test("an approval given in the app stays beside one for another list; one for the same list is replaced, and its other names are said to end")
    func sideBySide() async throws {
        let shown = try Self.proposal(added: [], reason: .settings)
        let day = Date(timeIntervalSince1970: 1_798_600_000)
        for (pushed, ending) in [("other.example.com", [String]()), ("corp.example.com", ["lab.example.com"])] {
            let b = try await Self.bench(shown)
            defer { try? FileManager.default.removeItem(at: b.base) }
            let other = KeptNamesApproval(names: try Self.proposal(added: ["lab.example.com"], pushed: [pushed]).names, term: .since(day))
            await b.helper.set { $0.record = other }
            await b.review.start()
            #expect(b.review.phase == .asking(shown, nil) && b.review.ending.map(\.rawValue) == ending, "\(pushed)")
        }
    }

    private static func pin(_ byte: UInt8) throws -> ServerPin {
        try #require(ServerPin(rawValue: "pin-sha256:" + Data(repeating: byte, count: 32).base64EncodedString()))
    }

    @Test("what was not approved before is marked and comes first, whatever the VPN asks for", arguments: [NamesProposal.Reason.gateways, .settings])
    func marksNew(reason: NamesProposal.Reason) throws {
        let first = try VPNEndpoint(host: "vpn.example.com", port: 443), second = try VPNEndpoint(host: "backup.example.com", port: 443)
        let kept = try Self.proposal(gateways: [first], keys: [Self.pin(1)]).names
        func new(_ proposal: NamesProposal, own: [String] = [], names: [String] = ["dev.example.com", "lab.example.com"], keys: [UInt8] = [1, 2]) throws -> NewInProposal {
            NewInProposal(proposal.names, since: [kept], profile: .init(
                servers: try own.map { try #require(IPAddressLiteral(rawValue: $0)) }, names: try names.map { try #require(DNSDomain(rawValue: $0)) },
                gateways: [first, second], keys: try keys.map(Self.pin)))
        }
        // Names and a server together, and the new server is not the one in use.
        let both = try Self.proposal(added: ["dev.example.com", "lab.example.com"], reason: reason, gateways: [first, second], keys: [Self.pin(1)])
        let marks = try new(both)
        #expect(marks.gateways == [second] && marks.names.map(\.rawValue) == ["lab.example.com"] && marks.keys.isEmpty && marks.servers.isEmpty)
        #expect(marks.inProfile == [.names, .servers])
        #expect(ApprovedNamesList.lines(both.names.gateways, new: marks.gateways, text: \.host)
            == [.init(text: "backup.example.com", isNew: true), .init(text: "vpn.example.com", isNew: false)])
        #expect(NamesApprovalText.new(marks, hasEarlier: true, isInUse: false)
            == ["The profile of this VPN has names and VPN servers that you did not approve before, marked “New”. If you did not add or trust them, choose Cancel."])
        // Only a server, only a key.
        #expect(try new(Self.proposal(reason: reason, gateways: [first, second], keys: [Self.pin(1)])).inProfile == [.servers])
        #expect(try new(Self.proposal(reason: reason, gateways: [first], keys: [Self.pin(1), Self.pin(2)])).inProfile == [.keys])
        // What the gateway sends is not said to be in the profile; own DNS servers are.
        let sent = try Self.proposal(reason: reason, servers: ["192.0.2.54"], pushed: ["corp.example.com", "new.example.com"], gateways: [first], keys: [Self.pin(1)])
        #expect(try new(sent).inProfile.isEmpty && new(sent).servers.count == 1 && new(sent).names.count == 1)
        #expect(try NamesApprovalText.new(new(sent), hasEarlier: true, isInUse: false)
            == ["This connection asks for DNS servers and names that you did not approve before and that are not in the profile now, marked “New”. If you did not expect this, ask your VPN administrator first."])
        // A name of the user does not hide a DNS server of the gateway.
        let mixed = try new(Self.proposal(added: ["lab.example.com"], reason: reason, servers: ["192.0.2.54"], gateways: [first], keys: [Self.pin(1)]))
        #expect(mixed.inProfile == [.names] && mixed.elsewhere == [.dnsServers])
        let lines = NamesApprovalText.new(mixed, hasEarlier: true, isInUse: false)
        #expect(lines.count == 2 && lines.last?.hasPrefix("This connection also asks for DNS servers that") == true)
        #expect(try new(sent, own: ["192.0.2.54"]).inProfile == [.dnsServers])
        // Taken out of the profile after the connect: never said to be in it.
        let edited = try new(Self.proposal(added: ["lab.example.com"], reason: reason, gateways: [first], keys: [Self.pin(1), Self.pin(2)]), names: [], keys: [1])
        #expect(edited.inProfile.isEmpty && edited.elsewhere == [.names, .keys])
        // Without an earlier approval nothing is marked: all of it is new.
        #expect(NewInProposal(both.names, since: [], profile: .init(gateways: [first, second])).isEmpty)
        #expect(NamesApprovalText.new(NewInProposal(), hasEarlier: false, isInUse: false).isEmpty)
        #expect(NamesApprovalText.new(NewInProposal(), hasEarlier: true, isInUse: false) == [NamesApprovalText.notTogether])
    }

    @Test("an OpenVPN profile's certificate rules are shown in place of keys, and marked when they are new")
    func certificateRules() async throws {
        func digest(_ pair: String) throws -> OpenVPNTrustDigest { try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: pair, count: 32))) }
        let server = try VPNEndpoint(host: "vpn.example.com", port: 1_194), old = try digest("0a"), new = try digest("0b")
        var kept = try Self.proposal(gateways: [server]).names, asked = kept
        (kept.rules, asked.rules) = ([old], [new])
        let marks = NewInProposal(asked, since: [kept], profile: .init(gateways: [server], rules: [new]))
        #expect(marks.rules == [new] && marks.inProfile == [.rules] && marks.elsewhere.isEmpty && !marks.isEmpty)
        #expect(NewInProposal(asked, since: [kept], profile: .init(gateways: [server])).elsewhere == [.rules])
        #expect(NewInProposal(kept, since: [kept], profile: .init()).isEmpty)
        #expect(NamesApprovalText.new(marks, hasEarlier: true, isInUse: false)
            == ["The profile of this VPN has certificate rules that you did not approve before, marked “New”. If you did not add or trust them, choose Cancel."])
        // What the window says the approval is for.
        #expect(NamesApprovalText.scope(asked) == NamesApprovalText.oneGatewayByRules)
        asked.gateways.append(try VPNEndpoint(host: "backup.example.com", port: 1_194))
        #expect(NamesApprovalText.scope(asked) == NamesApprovalText.gatewaysByRules)
        #expect(try NamesApprovalText.scope(Self.proposal(gateways: [server], keys: [Self.pin(1)]).names) == NamesApprovalText.oneGateway)
        #expect(try NamesApprovalText.scope(Self.proposal().names) == nil)
        // From the helper's answer.
        let names = try DNSApprovalNames(servers: asked.servers, gatewayDomains: asked.gatewayNames, profileDomains: asked.addedNames)
        let gateways = try #require(ProfileGateways(endpoints: asked.gateways, checks: [.openVPNTrust(new)])), token = try Self.proposal().token
        let result = DNSApprovalResult(approvals: [], proposal: .init(digest: token, names: names, gateways: gateways, reason: .first, inUse: false))
        let reading = try await HelperNamesApproval(helper: Kept(reading: .success(result))).read(for: ProfileID())
        #expect(reading.waiting?.names == asked && asked.keys.isEmpty)
    }

    @Test("the window marks by the helper's list, and says when its only server is not in the profile at this moment")
    func marksInTheWindow() async throws {
        let b = try await Self.bench(nil)
        defer { try? FileManager.default.removeItem(at: b.base) }
        let listed = try #require(b.profile.endpoints.first), other = try VPNEndpoint(host: "backup.example.com", port: 8443)
        let shown = try Self.proposal(reason: .settings, gateways: [listed, other], keys: [Self.pin(1)])
        let earlier = KeptNamesApproval(names: try Self.proposal(gateways: [listed], keys: [Self.pin(1)]).names, term: .since(Date(timeIntervalSince1970: 1_798_600_000)))
        await b.helper.set { ($0.proposal, $0.record) = (shown, earlier) }
        await b.review.start()
        #expect(b.review.new.gateways == [other] && b.review.hasEarlier && !b.review.isUnlisted)
        // The earlier approval goes while the window is open: it looks different, so no dialog opens.
        await b.helper.set { $0.record = nil }
        await b.review.approve()
        #expect(b.review.phase == .asking(shown, .changed) && b.review.new.isEmpty && !b.review.hasEarlier && b.owner.reasons.isEmpty)
        let alone = try Self.proposal("b", reason: .gateways, gateways: [other], keys: [Self.pin(1)])
        await b.helper.set { ($0.proposal, $0.record) = (alone, earlier) }
        await b.review.approve()
        #expect(b.review.phase == .asking(alone, .changed) && b.review.isUnlisted)
        // New, but never said to be in the profile.
        #expect(b.review.new.gateways == [other] && b.review.new.inProfile.isEmpty)
        #expect(b.review.new.elsewhere.contains(.servers))
        // Only what is true now and in the helper's list, not how the connection began.
        #expect(NamesApprovalText.unlisted.hasPrefix("The server and port in this list are not in this VPN's profile now. The approval counts for no other server."))
    }

    @Test("names that only the earlier approval has are named before the yes")
    func endingNames() async throws {
        let b = try await Self.bench(try Self.proposal(added: [], inUse: true))
        defer { try? FileManager.default.removeItem(at: b.base) }
        let earlier = KeptNamesApproval(names: try Self.proposal(added: ["dev.example.com"]).names, term: .until(Date(timeIntervalSince1970: 1_799_300_000)))
        await b.helper.set { $0.record = earlier }
        await b.review.start()
        #expect(b.review.ending.map(\.rawValue) == ["dev.example.com"])
        // The approval in place changes while the window is open.
        let wider = KeptNamesApproval(names: try Self.proposal(added: ["dev.example.com", "lab.example.com"]).names, term: earlier.term)
        await b.helper.set { $0.record = wider }
        await b.review.approve()
        #expect(b.review.ending.map(\.rawValue) == ["dev.example.com", "lab.example.com"])
        #expect(b.owner.reasons.isEmpty)
        // A name above it still covers it.
        #expect(wider.names.missing(in: try Self.proposal(added: ["example.com"]).names).isEmpty)
        #expect(try Self.proposal(added: ["notexample.com"]).names.missing(in: try Self.proposal(added: ["example.com"]).names).count == 1)
        // Once the profile has them, nothing ends.
        let whole = try Self.proposal("b", added: ["dev.example.com", "lab.example.com"], inUse: true)
        await b.helper.set { $0.proposal = whole }
        await b.review.approve()
        #expect(b.review.phase == .asking(whole, .changed) && b.review.ending.isEmpty)
    }

    @Test("without a confirmation nothing is sent, and the window asks again", arguments: [
        (OwnerConfirmationResult.cancelled, NamesApprovalReview.Note.cancelled), (.notConfirmed, .notConfirmed),
        (.noPassword, .noPassword), (.unavailable, .noDialog),
    ])
    func notConfirmed(result: OwnerConfirmationResult, note: NamesApprovalReview.Note) async throws {
        let shown = try Self.proposal()
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.owner.result = result
        await b.review.start()
        await b.review.approve()
        #expect(b.review.phase == .asking(shown, note))
        #expect(await b.helper.approvals.isEmpty)
    }

    @Test("a change before the dialog shows the new list and opens no dialog")
    func changedBefore() async throws {
        let b = try await Self.bench(try Self.proposal("a"))
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        let newer = try Self.proposal("b", added: [])
        await b.helper.set { $0.proposal = newer }
        await b.review.approve()
        #expect(b.review.phase == .asking(newer, .changed))
        #expect(b.owner.reasons.isEmpty)
        #expect(await b.helper.approvals.isEmpty)
    }

    @Test("an approval in place that changes during the dialog is shown first, and nothing is sent")
    func endingChangesDuring() async throws {
        let b = try await Self.bench(try Self.proposal(added: [], inUse: true))
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        #expect(b.review.ending.isEmpty)
        let wider = KeptNamesApproval(names: try Self.proposal(added: ["lab.example.com"]).names, term: .until(Date(timeIntervalSince1970: 1_799_300_000)))
        b.owner.whileOpen = { await b.helper.set { $0.record = wider } }
        await b.review.approve()
        #expect(b.review.ending.map(\.rawValue) == ["lab.example.com"])
        #expect(b.review.phase == .asking(try Self.proposal(added: [], inUse: true), .changed))
        #expect(await b.helper.approvals.isEmpty)
    }

    @Test("a yes that the helper refuses as out of date is asked again")
    func refused() async throws {
        let shown = try Self.proposal()
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        await b.helper.set { $0.answer = .notCurrent }
        await b.review.approve()
        #expect(b.review.phase == .asking(shown, .renewed))
        #expect(await b.helper.approvals == [shown])
        #expect(b.model.namesApprovals[b.profile.id]?.kept.isEmpty == true)
    }

    @Test("a change during the dialog is asked again, never approved by itself")
    func changedDuring() async throws {
        let first = try Self.proposal("a"), newer = try Self.proposal("b", added: [])
        let b = try await Self.bench(first)
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        b.owner.whileOpen = { await b.helper.set { $0.proposal = newer } }
        await b.review.approve()
        #expect(b.review.phase == .asking(newer, .changed))
        #expect(await b.helper.approvals.isEmpty)
        #expect(await b.helper.record == nil)
    }

    @Test("closing the window ends the dialog, and a late confirmation sends nothing")
    func closed() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        b.owner.whileOpen = { b.review.close() }
        await b.review.approve()
        #expect(b.owner.cancels == 1)
        #expect(await b.helper.approvals.isEmpty)
    }

    @Test("a proposal that ended leaves nothing to approve")
    func ended() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        await b.helper.set { $0.proposal = nil }
        await b.review.approve()
        #expect(b.review.phase == .ended && b.owner.reasons.isEmpty)
        let next = NamesApprovalReview(model: b.model, profile: b.profile)
        await next.start()
        #expect(next.phase == .nothingWaits)
    }

    @Test("a VPN that drops during the dialog says that nothing was approved")
    func endedDuring() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        b.owner.whileOpen = { await b.helper.set { $0.proposal = nil } }
        await b.review.approve()
        #expect(b.review.phase == .ended)
    }

    @Test("a renewed request for the same list goes on for the same connection only", arguments: [true, false])
    func renewed(isSameConnection: Bool) async throws {
        let b = try await Self.bench(try Self.proposal("a"))
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.model.runtimeStates[b.profile.id] = .connected(AttemptID())
        await b.review.start()
        let fresh = try Self.proposal("b")
        await b.helper.set { $0.proposal = fresh }
        if !isSameConnection { b.model.runtimeStates[b.profile.id] = .connected(AttemptID()) }
        await b.review.approve()
        #expect(b.review.phase == (isSameConnection ? .approved(fresh) : .asking(fresh, .renewed)))
        #expect(await b.helper.approvals == (isSameConnection ? [fresh] : []))
        #expect(b.owner.reasons.count == (isSameConnection ? 1 : 0))
    }

    @Test("a request that is renewed during the dialog is asked again, and says that the list is the same")
    func renewedDuring() async throws {
        let b = try await Self.bench(try Self.proposal("a"))
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        let fresh = try Self.proposal("b")
        b.owner.whileOpen = { await b.helper.set { $0.proposal = fresh } }
        await b.review.approve()
        #expect(b.review.phase == .asking(fresh, .renewed))
    }

    @Test("a helper that does not answer or cannot save never looks like an approval")
    func helperTrouble() async throws {
        let shown = try Self.proposal()
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        await b.helper.set { $0.answer = .notSaved }
        await b.review.approve()
        #expect(b.review.phase == .asking(shown, .notSaved))
        await b.helper.set { $0.answer = .full }
        await b.review.approve()
        #expect(b.review.phase == .asking(shown, .full))
        await b.helper.set { $0.answer = .unknown }
        await b.review.approve()
        #expect(b.review.phase == .unknown)
        await b.helper.set { $0.isSilent = true }
        let second = NamesApprovalReview(model: b.model, profile: b.profile)
        await second.start()
        #expect(second.phase == .unavailable)
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id] == NamesApprovalState(isUnreadable: true))
    }

    @Test("a yes whose answer was lost stays unknown, and the page still says what to do next", arguments: [true, false])
    func lostAnswer(isSaved: Bool) async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        let attempt = AttemptID()
        b.model.runtimeStates[b.profile.id] = .connected(attempt)
        await b.review.start()
        await b.helper.set { $0.answer = .unknown; $0.savesSilently = isSaved }
        await b.review.approve()
        #expect(b.review.phase == .unknown)
        // The lost answer is followed either way; the page says something only
        // beside an approval that is there.
        let state = try #require(b.model.namesApprovals[b.profile.id])
        #expect(state.reconnect?.attempt == attempt)
        #expect(state.reconnect?.said == (isSaved ? .nextConnection : .nothing))
        #expect(state.saysReconnect == isSaved)
    }

    @Test("a different approval that is found after a lost answer gets no hint to reconnect")
    func lostAnswerOtherApproval() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.model.runtimeStates[b.profile.id] = .connected(AttemptID())
        await b.review.start()
        let other = KeptNamesApproval(names: try Self.proposal(added: []).names, term: .since(Date(timeIntervalSince1970: 1_798_800_000)))
        await b.helper.set { $0.answer = .unknown; $0.savesInstead = other }
        await b.review.approve()
        #expect(b.review.phase == .unknown)
        #expect(b.model.namesApprovals[b.profile.id]?.kept == [other])
        #expect(b.model.namesApprovals[b.profile.id]?.saysReconnect == false)
        #expect(b.model.namesApprovals[b.profile.id]?.reconnect?.said == .nothing)
    }

    @Test("the hint to reconnect goes when another approval takes the place of its own")
    func hintFollowsItsApproval() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.model.runtimeStates[b.profile.id] = .connected(AttemptID())
        await b.review.start()
        await b.review.approve()
        #expect(b.model.namesApprovals[b.profile.id]?.saysReconnect == true)
        await b.helper.set { $0.isSilent = true }
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.saysReconnect == false)
        await b.helper.set { $0.isSilent = false }
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.saysReconnect == true)
        let other = KeptNamesApproval(names: try Self.proposal(added: []).names, term: .since(Date(timeIntervalSince1970: 1_798_800_000)))
        await b.helper.set { $0.record = other }
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.reconnect == nil)
    }

    @Test("a connection that changes during the reading is read again, and the yes goes to the new one")
    func attemptChanges() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        let first = AttemptID(), second = AttemptID(), model = b.model, id = b.profile.id
        model.runtimeStates[id] = .connected(first)
        await b.helper.set { $0.whileReading = { await MainActor.run { model.runtimeStates[id] = .connected(second) } } }
        await b.review.start()
        await b.review.approve()
        #expect(await b.helper.attempts == [second])
    }

    @Test("taking back asks for no confirmation, and says when it is not done", arguments: [
        (NamesTakeBackAnswer.done, false), (.failed, true),
    ])
    func takesBack(answer: NamesTakeBackAnswer, isKept: Bool) async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        await b.review.approve()
        let asked = b.owner.reasons.count
        await b.helper.set { $0.takeBackAnswer = answer }
        await b.model.takeBackNamesApproval(b.profile.id)
        let state = try #require(b.model.namesApprovals[b.profile.id])
        #expect(!state.kept.isEmpty == isKept)
        #expect(state.takeBackProblem == (isKept ? .failed : nil))
        #expect(b.owner.reasons.count == asked)
    }

    @Test("after a failed answer the page can ask again, and shows what the helper says then")
    func recovers() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        await b.review.approve()
        await b.helper.set { $0.takeBackAnswer = .failed; $0.isSilent = true }
        await b.model.takeBackNamesApproval(b.profile.id)
        var state = try #require(b.model.namesApprovals[b.profile.id])
        #expect(state.isUnreadable && state.takeBackProblem == .failed)
        await b.helper.set { $0.isSilent = false }
        await b.model.reloadNamesApproval(b.profile.id)
        state = try #require(b.model.namesApprovals[b.profile.id])
        #expect(!state.isUnreadable && !state.kept.isEmpty && state.takeBackProblem == .failed)
        await b.helper.set { $0.takeBackAnswer = .done }
        await b.model.takeBackNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.isEmpty == true)
    }

    @Test("names that are not proven gone are said until the helper proves it")
    func cleaningUp() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        await b.review.approve()
        await b.helper.set { $0.takeBackAnswer = .cleaningUp }
        await b.model.takeBackNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.kept.isEmpty == true)
        // Leaving the connection is no proof.
        for state in [ProfileRuntimeState.disconnected, .failed(.gatewayUnreachable)] {
            b.model.runtimeStates[b.profile.id] = state
            await b.model.reloadNamesApproval(b.profile.id)
            #expect(b.model.namesApprovals[b.profile.id]?.takeBackProblem == .cleaningUp)
        }
        await b.helper.set { $0.takeBackAnswer = .done }
        await b.model.takeBackNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.isEmpty == true)
    }

    @Test("only a report without this profile's names proves them gone")
    func proof() {
        let up = AttemptID()
        for gone in [NamesEvidence(attempt: up, dns: .failed), .init(attempt: up, dns: .notApplied),
                     .init(attempt: up, dns: .publicationHeld, hold: .notApproved), .init(ended: up, isCleanedUp: true)] {
            #expect(gone.provesNamesGone)
        }
        for left in [NamesEvidence(), .init(attempt: up), .init(attempt: up, dns: .configured), .init(attempt: up, dns: .cleanupPending),
                     .init(attempt: up, dns: .failedCleanupPending), .init(attempt: up, dns: .publicationHeld, hold: .namesHeld),
                     .init(attempt: up, ended: AttemptID(), isCleanedUp: true), .init(ended: up)] {
            #expect(!left.provesNamesGone)
        }
    }

    @Test("what the app knew at the take-back is no proof, also when other details change")
    func freshness() {
        let known = NamesEvidence(attempt: AttemptID(), dns: .publicationHeld, hold: .notApproved)
        #expect(!known.isNews(since: known))
        #expect(NamesEvidence(attempt: known.attempt, dns: .failed).isNews(since: known))
        #expect(known.isNews(since: nil))
        #expect(!NamesEvidence(attempt: known.attempt, dns: .configured).isNews(since: known))
    }

    @Test("a deletion stays owed until the approval is gone, also after a restart of the app")
    func deletion() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        await b.review.approve()
        await b.helper.set { $0.takeBackAnswer = .failed }
        await b.model.deleteProfile(b.profile.id)
        #expect(b.model.pendingDeletions.map(\.id) == [b.profile.id])
        #expect(b.model.pendingDeletions.first?.rest != nil)
        #expect(await b.helper.record != nil)

        // The next start asks again by itself.
        await b.helper.set { $0.takeBackAnswer = .done }
        var dependencies = b.model.dependencies
        dependencies = AppDependencies(
            profileStore: ProfileStore(paths: ProfileStorePaths(baseDirectory: b.base)), credentialStore: dependencies.credentialStore,
            helperLeaseService: dependencies.helperLeaseService, helperStatusSource: dependencies.helperStatusSource,
            adapters: dependencies.adapters, clock: dependencies.clock, timeouts: dependencies.timeouts, namesApproval: b.helper
        )
        let next = AppModel(dependencies: dependencies).ignoringUnresponsiveHelper()
        await next.start()
        #expect(await eventually { next.pendingDeletions.isEmpty })
        #expect(await b.helper.record == nil)
        #expect(try await next.profileStore.cleanupEntries().isEmpty)
    }

    @Test("without a registered helper a deletion can end", arguments: [
        (HelperRegistrationObservation?.none, true), (.notRegistered, true), (.notFound, true),
        (.enabled, false), (.requiresApproval, false), (.unknown, false),
    ])
    func deletionWithoutHelper(registration: HelperRegistrationObservation?, ends: Bool) async {
        let helper = Helper(nil)
        await helper.set { $0.takeBackAnswer = .failed }
        let status = FixedHelperStatusSource(HelperObservation(registration: registration, probe: nil))
        #expect(await NamesApprovalCleanup.isGone(ProfileID(), approvals: helper, status: status) == ends)
    }

    @Test("a page warns about an unreadable approval only where a helper may run", arguments: [
        (HelperRegistrationObservation?.none, false), (.notRegistered, false), (.notFound, false), (.requiresApproval, false),
        (.enabled, true), (.unknown, true),
    ])
    func warning(registration: HelperRegistrationObservation?, warns: Bool) async throws {
        let b = try await Self.bench(nil)
        defer { try? FileManager.default.removeItem(at: b.base) }
        let old = b.model.dependencies
        await b.helper.set { $0.isSilent = true; $0.takeBackAnswer = .failed }
        let model = AppModel(dependencies: AppDependencies(
            profileStore: old.profileStore, credentialStore: old.credentialStore, helperLeaseService: old.helperLeaseService,
            helperStatusSource: FixedHelperStatusSource(HelperObservation(registration: registration, probe: nil)),
            adapters: old.adapters, clock: old.clock, timeouts: old.timeouts, namesApproval: b.helper
        ))
        await model.reloadNamesApproval(b.profile.id)
        #expect(model.namesApprovals[b.profile.id]?.isEmpty == !warns)
        // It is no proof that an approval is gone.
        await model.takeBackNamesApproval(b.profile.id)
        #expect(model.namesApprovals[b.profile.id]?.takeBackProblem == .failed)
    }

    #if ZEOVPN_ROUTE_SLICE
    @Test("the popover says that names wait, from the helper's report alone")
    func popover() async throws {
        let b = try await Self.bench(nil)
        defer { try? FileManager.default.removeItem(at: b.base) }
        let attempt = AttemptID(), digest = try Self.proposal().token
        let name = try #require(DNSDomain(rawValue: "dev.example.com"))
        let plan = try EngineNetworkReport.DNSPlan(servers: [try #require(IPAddressLiteral(rawValue: "192.0.2.53"))], matchDomainCount: 1, skippedServers: [])
        var failure: EngineNetworkReport.DNSDiagnosis.Failure?, hasChanged = false
        func waits(_ dns: EngineNetworkReport.DNSState?, _ hold: EngineNetworkReport.DNSHold? = nil, proposal: DNSProposalDigest?,
                   skipped: [EngineNetworkReport.SkippedDNSDomain] = [], state: ProfileRuntimeState? = nil) throws -> Bool {
            var details = RuntimeConnectionDetails(attemptID: attempt)
            details.network = try EngineNetworkReport(
                installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: [],
                skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: skipped.count, failure: nil, dns: dns, dnsPlan: dns == .configured ? plan : nil,
                dnsSkippedDomains: skipped,
                dnsDiagnosis: dns != .failed ? nil : try failure.map { try .init(failure: $0, added: true, gradedPolls: 1, evidenceMisses: 0, ungradedPolls: 0, lastPoll: .passed) },
                // A report without a DNS state never says that it changed.
                dnsHold: hold, dnsProposal: proposal, dnsChangedSinceConnect: hasChanged && dns != nil)
            b.model.connectionDetails[b.profile.id] = details
            b.model.runtimeStates[b.profile.id] = state ?? .connected(attempt)
            return try #require(b.model.popoverRows.first).namesWait
        }
        for hold in [EngineNetworkReport.DNSHold.notApproved, .approvalChanged, .approvalExpired] {
            #expect(try waits(.publicationHeld, hold, proposal: digest))
            // Nothing that the user could approve, or nothing connected.
            #expect(try !waits(.publicationHeld, hold, proposal: nil))
            #expect(try !waits(.publicationHeld, hold, proposal: digest, state: .disconnected))
        }
        #expect(try !waits(.publicationHeld, .namesHeld, proposal: digest))
        // An earlier approval still covers all of them, or only some.
        #expect(try !waits(.configured, proposal: digest))
        #expect(try waits(.configured, proposal: digest, skipped: [.init(domain: name, reason: .notApproved)]))
        #expect(b.model.namesWork(for: b.profile.id) && b.model.namesApprovals.isEmpty)

        // Another VPN has one of the names.
        #expect(try !waits(.configured, proposal: digest, skipped: [.init(domain: name, reason: .heldByOtherVPN)]) && !b.model.namesWork(for: b.profile.id))

        // An approval that ended during the connection, and one that the user took back in it.
        failure = .activationRevoked
        #expect(try waits(.failed, proposal: digest) && !b.model.namesWork(for: b.profile.id))
        await b.model.takeBackNamesApproval(b.profile.id)
        #expect(try !waits(.failed, proposal: digest))
        #expect(try !waits(.publicationHeld, .notApproved, proposal: digest))
        #expect(try !waits(.configured, proposal: digest, skipped: [.init(domain: name, reason: .notApproved)]))
        await b.helper.set { $0.takeBackAnswer = .failed }
        await b.model.takeBackNamesApproval(b.profile.id)
        #expect(try waits(.failed, proposal: digest))
        // Failed for another reason: a yes would not help.
        failure = .notReady
        #expect(try !waits(.failed, proposal: digest))

        // Nothing can be asked in this connection: the server changed what it sends.
        failure = .activationRevoked
        #expect(try !waits(.failed, proposal: nil) && !b.model.namesNeedNewConnection(for: b.profile.id))
        hasChanged = true
        #expect(try !waits(.failed, proposal: nil) && b.model.namesNeedNewConnection(for: b.profile.id))
        #expect(try !waits(.publicationHeld, .notApproved, proposal: nil) && b.model.namesNeedNewConnection(for: b.profile.id))
        // Not while a repair runs, or before its names are settled.
        b.model.connectionDetails[b.profile.id]?.isReconnecting = true
        #expect(!b.model.namesNeedNewConnection(for: b.profile.id))
        failure = nil
        #expect(try !waits(nil, proposal: nil) && !b.model.namesNeedNewConnection(for: b.profile.id))
        #expect(try !waits(.configured, proposal: nil) && !b.model.namesNeedNewConnection(for: b.profile.id))
        #expect(try !waits(.publicationHeld, .notApproved, proposal: nil, state: .disconnected) && !b.model.namesNeedNewConnection(for: b.profile.id))
    }

    private static func startReport(_ dns: EngineNetworkReport.DNSState = .publicationHeld, starting: DNSProposalDigest? = nil,
                                    last: EngineNetworkReport.DNSLastStart? = nil) throws -> EngineNetworkReport {
        let plan = try EngineNetworkReport.DNSPlan(servers: [try #require(IPAddressLiteral(rawValue: "192.0.2.53"))], matchDomainCount: 1, skippedServers: [])
        return try EngineNetworkReport(
            installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: [], skippedOverflow: 0,
            dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, dns: dns, dnsPlan: dns == .configured ? plan : nil,
            dnsStarting: starting, dnsLastStart: last)
    }

    private static func show(_ report: EngineNetworkReport, answer: NamesAnswerID?, in b: Bench, attempt: AttemptID) {
        var details = RuntimeConnectionDetails(attemptID: attempt)
        (details.network, details.namesAnswer) = (report, answer)
        b.model.connectionDetails[b.profile.id] = details
    }

    @Test("names that start right after the yes: no hint to reconnect while they start, and the end is told as the helper reports it")
    func startsWhileConnected() async throws {
        let shown = try Self.proposal(), attempt = AttemptID(), token = shown.token
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.model.runtimeStates[b.profile.id] = .connected(attempt)
        Self.show(try Self.startReport(), answer: nil, in: b, attempt: attempt)
        await b.review.start()
        await b.helper.set { $0.answer = .starting }
        await b.review.approve()
        let yes = try #require(b.model.namesApprovals[b.profile.id]?.reconnect?.answer)
        func text() -> String? {
            NamesApprovalText.approved(shown, work: b.review.namesWork, start: b.review.namesStart)
        }
        // aStatusAskedBeforeTheYesDecidesNothing
        #expect(b.review.phase == .approved(shown) && b.review.namesStart == .starting && text() == NamesApprovalText.starting)
        Self.show(try Self.startReport(starting: token), answer: yes, in: b, attempt: attempt)
        #expect(b.review.namesStart == .starting && !b.model.namesWait(for: b.profile.id))
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.saysReconnect == true)

        let failed = EngineNetworkReport.DNSLastStart(digest: token, end: .held(.namesHeld))
        Self.show(try Self.startReport(last: failed), answer: yes, in: b, attempt: attempt)
        #expect(text() == NamesApprovalText.heldElsewhere)
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.reconnect != nil)

        Self.show(try Self.startReport(.configured, last: .init(digest: token, end: .configured)), answer: yes, in: b, attempt: attempt)
        #expect(text() == "Approved. The names work now.")
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.reconnect == nil)
        // Another connection: nothing of this start holds there.
        b.model.runtimeStates[b.profile.id] = .connected(AttemptID())
        #expect(b.review.namesStart == nil)
    }

    @Test("after a lost answer and a failed reading, the helper's report still tells how the names go on")
    func lostAnswerThenReport() async throws {
        let shown = try Self.proposal(), attempt = AttemptID()
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.model.runtimeStates[b.profile.id] = .connected(attempt)
        await b.review.start()
        await b.helper.set { $0.answer = .unknown; $0.savesSilently = true; $0.failsAfterApproval = true }
        await b.review.approve()
        #expect(b.review.phase == .unknown && b.model.namesApprovals[b.profile.id]?.saysReconnect == false)
        Self.show(try Self.startReport(starting: shown.token), answer: nil, in: b, attempt: attempt)
        await b.helper.set { $0.isSilent = false }
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.shownHint != nil && b.review.namesStart == .starting)
    }

    @Test("after a lost answer an approval that is not there yet proves nothing, and the later report is still understood")
    func lostAnswerSavedLater() async throws {
        let shown = try Self.proposal(), attempt = AttemptID()
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.model.runtimeStates[b.profile.id] = .connected(attempt)
        await b.review.start()
        await b.helper.set { $0.answer = .unknown }
        await b.review.approve()
        await b.model.reloadNamesApproval(b.profile.id)
        let early = try #require(b.model.namesApprovals[b.profile.id])
        #expect(early.kept.isEmpty && early.reconnect != nil && early.shownHint == nil && !early.saysReconnect)
        let names = shown.names
        await b.helper.set {
            $0.record = KeptNamesApproval(names: names, term: .since(Date(timeIntervalSince1970: 1_798_700_000)))
            $0.proposal = nil
        }
        Self.show(try Self.startReport(starting: shown.token), answer: nil, in: b, attempt: attempt)
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.shownHint != nil && b.review.namesStart == .starting)
    }

    @Test("after a save that changes routes, names or DNS servers, nothing is promised for the next connection; saved back, the hint is there again")
    func hintAfterASave() async throws {
        let shown = try Self.proposal(), attempt = AttemptID()
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.model.runtimeStates[b.profile.id] = .connected(attempt)
        Self.show(try Self.startReport(), answer: nil, in: b, attempt: attempt)
        await b.review.start()
        await b.review.approve()
        // What the page and the window say now.
        func texts() -> [String?] {
            let changed = b.model.policyChangedSinceConnect(b.profile.id)
            return [b.review.namesStart.flatMap { NamesApprovalText.start($0, changed: changed) },
                    NamesApprovalText.approved(shown, work: b.review.namesWork, start: b.review.namesStart, changed: b.review.policyChanged)]
        }
        func save(_ change: (inout ProfileDraft) -> Void) async throws {
            var draft = ProfileDraft(try #require(b.model.profiles.first))
            change(&draft)
            guard case .saved = await b.model.save(draft, mode: .edit(b.profile.id)) else { Issue.record("not saved"); return }
            #expect(b.model.runtimeStates[b.profile.id] == .connected(attempt))
        }
        let hint: [String?] = [NamesApprovalText.reconnect, "Approved. " + NamesApprovalText.reconnect]
        let changed: [String?] = [NamesApprovalText.settingsChanged, "Approved. " + NamesApprovalText.settingsChanged]
        #expect(texts() == hint)

        try await save { $0.displayName = "Lab VPN" }
        #expect(texts() == hint, "a new name changes nothing for the names")
        try await save { $0.usesGatewayNames = false }
        #expect(texts() == changed, "names off")
        try await save { $0.usesGatewayNames = true }
        #expect(texts() == hint, "as at the connect")
        let server = try #require(IPAddressLiteral(rawValue: "198.51.100.53"))
        try await save { $0.dnsServers = [server] }
        #expect(texts() == changed, "other servers")
        try await save { ($0.dnsServers, $0.usesGatewayRoutes) = ([], false) }
        #expect(RouteOverlap.leavesNoRoute(b.model.profiles.first?.networkPolicyExtension))
        #expect(texts() == changed, "no route")

        // The window before the yes, by the same rule.
        #expect(b.review.policyChanged)
        #expect(NamesApprovalText.whenTheyStart(changed: true).hasSuffix(". " + NamesApprovalText.settingsChanged))
        #expect(!NamesApprovalText.whenTheyStart(changed: true).contains("next connection"))
        #expect(NamesApprovalText.whenTheyStart(changed: false).contains("If not, they start with the next connection"))

        // The end of a start stays told; only the next connection is not.
        let yes = try #require(b.model.namesApprovals[b.profile.id]?.reconnect?.answer)
        for end in [EngineNetworkReport.DNSLastStart.End.failed, .held(nil), .held(.namesHeld), .held(.ownServerUnusable)] {
            Self.show(try Self.startReport(last: .init(digest: shown.token, end: end)), answer: yes, in: b, attempt: attempt)
            for text in texts() {
                #expect(text?.hasPrefix(NamesApprovalText.didNotStart) == true && text?.hasSuffix(NamesApprovalText.settingsChanged) == true, "\(end)")
                #expect(text?.localizedCaseInsensitiveContains("reconnect") == false && text?.contains("next") == false, "\(end)")
            }
        }
        // Another approval comes first, and the settings changed too.
        for hold in [EngineNetworkReport.DNSHold.notApproved, .approvalExpired, .approvalChanged] {
            #expect(NamesApprovalText.start(.ended(.held(hold)), changed: true) == NamesApprovalText.needsNewApproval + " " + NamesApprovalText.settingsChanged)
        }
        for start in [NamesStart.starting, .ended(.configured), .superseded, .unknown] {
            #expect(NamesApprovalText.start(start, changed: true) == NamesApprovalText.start(start))
        }
    }

    @Test("a report tells every part of the policy it was started with, and the order of the DNS servers does not count")
    func startedPolicy() throws {
        let left = try #require(IPPrefix(rawValue: "203.0.113.0/24")), added = try #require(IPPrefix(rawValue: "198.51.100.0/24"))
        let name = try #require(DNSDomain(rawValue: "dev.example.com"))
        let servers = try ["198.51.100.53", "198.51.100.54"].map { try #require(IPAddressLiteral(rawValue: $0)) }
        let report = try EngineNetworkReport(
            installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: [], skippedOverflow: 0,
            dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, leftOutRoutes: [left], addedRoutes: [added], addedDomains: [name],
            ownDNSServers: servers, usesGatewayNames: false, usesGatewayRoutes: false)
        func policy(left: [IPPrefix], added: [IPPrefix], names: [DNSDomain], servers: [IPAddressLiteral], routes: Bool = false, gatewayNames: Bool = false) throws -> NetworkPolicy {
            try NetworkPolicy(excludedRoutes: left, includedRoutes: added, extraDomains: names, dnsServers: servers, usesGatewayRoutes: routes, usesGatewayNames: gatewayNames)
        }
        #expect(report.wasStarted(with: try policy(left: [left], added: [added], names: [name], servers: servers)))
        #expect(report.wasStarted(with: try policy(left: [left], added: [added], names: [name], servers: servers.reversed())))
        let others = [
            try policy(left: [], added: [added], names: [name], servers: servers), try policy(left: [left], added: [], names: [name], servers: servers),
            try policy(left: [left], added: [added], names: [], servers: servers), try policy(left: [left], added: [added], names: [name], servers: [servers[0]]),
            try policy(left: [left], added: [added], names: [name], servers: servers, routes: true),
            try policy(left: [left], added: [added], names: [name], servers: servers, gatewayNames: true),
        ]
        #expect(others.allSatisfy { !report.wasStarted(with: $0) } && !report.wasStarted(with: nil))
        #expect(try Self.startReport().wasStarted(with: nil))
    }

    @Test("a yes in a connection that shows a later start says nothing about its own end, and its line goes")
    func supersededStart() async throws {
        let shown = try Self.proposal(), attempt = AttemptID()
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.model.runtimeStates[b.profile.id] = .connected(attempt)
        await b.review.start()
        await b.helper.set { $0.answer = .starting }
        await b.review.approve()
        let yes = try #require(b.model.namesApprovals[b.profile.id]?.reconnect?.answer)
        let later = EngineNetworkReport.DNSLastStart(digest: try Self.proposal("b").token, end: .failed)
        // twoStartsThatEndedBetweenTwoLooksLeaveNoStartingText
        Self.show(try Self.startReport(.failed, last: later), answer: yes, in: b, attempt: attempt)
        #expect(b.review.namesStart == .superseded && NamesApprovalText.start(.superseded) == nil)
        await b.model.reloadNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.reconnect == nil && b.model.namesApprovals[b.profile.id]?.kept.count == 1)
    }

    @Test("an approval taken back while its names start asks again, although the same proposal is the one whose start ended")
    func takenBackWhileStarting() async throws {
        let shown = try Self.proposal(), attempt = AttemptID(), token = shown.token
        let b = try await Self.bench(shown)
        defer { try? FileManager.default.removeItem(at: b.base) }
        b.model.runtimeStates[b.profile.id] = .connected(attempt)
        await b.review.start()
        await b.helper.set { $0.answer = .starting }
        await b.review.approve()
        await b.model.takeBackNamesApproval(b.profile.id)
        await b.helper.set { $0.proposal = shown }
        var details = RuntimeConnectionDetails(attemptID: attempt)
        details.network = try EngineNetworkReport(
            installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: [], skippedOverflow: 0,
            dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, dns: .publicationHeld, dnsHold: .notApproved, dnsProposal: token,
            dnsLastStart: .init(digest: token, end: .held(nil)))
        b.model.connectionDetails[b.profile.id] = details
        await b.model.reloadNamesApproval(b.profile.id)
        let state = try #require(b.model.namesApprovals[b.profile.id])
        #expect(state.waiting == shown && state.reconnect == nil && state.kept.isEmpty)
    }

    @Test("a start is told by its own yes alone")
    func startOrder() throws {
        let mine = try Self.proposal("a"), other = try Self.proposal("b").token, attempt = AttemptID(), yes = NamesAnswerID(), earlier = NamesAnswerID()
        func hint(_ said: NamesApprovalState.Reconnect.Said) -> NamesApprovalState.Reconnect {
            .init(attempt: attempt, names: mine.names, token: mine.token, answer: yes, said: said)
        }
        func last(_ digest: DNSProposalDigest) -> EngineNetworkReport.DNSLastStart { .init(digest: digest, end: .failed) }
        // anOlderEndDoesNotStopTheStartingText
        #expect(NamesStart(hint(.starting), report: try Self.startReport(starting: mine.token, last: last(other)), answer: yes) == .starting)
        #expect(NamesStart(hint(.starting), report: try Self.startReport(last: last(other)), answer: nil) == .starting)
        #expect(NamesStart(hint(.starting), report: try Self.startReport(last: last(other)), answer: earlier) == .starting)
        #expect(NamesStart(hint(.starting), report: try Self.startReport(starting: other, last: last(mine.token)), answer: yes) == .ended(.failed))
        #expect(NamesStart(hint(.starting), report: try Self.startReport(starting: other), answer: yes) == .superseded)
        // The same proposal answered twice: the earlier end is not the end of the new start.
        #expect(NamesStart(hint(.starting), report: try Self.startReport(last: last(mine.token)), answer: nil) == .starting)
        #expect(NamesStart(hint(.starting), report: try Self.startReport(last: last(mine.token)), answer: earlier) == .starting)
        #expect(NamesStart(hint(.starting), report: try Self.startReport(starting: mine.token), answer: yes) == .starting)
        // The answer was lost, or it was "the next connection".
        #expect(NamesStart(hint(.nextConnection), report: try Self.startReport(), answer: yes) == .nextConnection)
        #expect(NamesStart(hint(.nextConnection), report: try Self.startReport(starting: mine.token), answer: nil) == .starting)
        #expect(NamesStart(hint(.nothing), report: try Self.startReport(), answer: yes) == .unknown && NamesApprovalText.start(.unknown) == nil)
        #expect(NamesStart(hint(.nothing), report: try Self.startReport(last: last(mine.token)), answer: yes) == .ended(.failed))
        // Another approval is needed: a reconnect alone would not help.
        #expect(NamesApprovalText.start(.ended(.held(.approvalChanged))) == NamesApprovalText.needsNewApproval)
        #expect(NamesApprovalText.start(.nextConnection) == NamesApprovalText.reconnect)
        let unusable = try #require(NamesApprovalText.start(.ended(.held(.ownServerUnusable))))
        #expect(unusable.hasPrefix(NamesApprovalText.couldNotStart) && unusable.hasSuffix(NamesApprovalText.reconnect))
        #expect(unusable.contains(RouteReportDisplay.reason(EngineNetworkReport.DNSHold.ownServerUnusable)))
        #expect(RouteReportDisplay(try Self.startReport(starting: other), ended: false).dnsState == "DNS starting: you approved the names")
        #expect(RouteReportDisplay(try Self.startReport(starting: other), ended: true).dnsState != "DNS starting: you approved the names")
    }
    #endif

    @Test("the page tells an earlier approval, a change and a first question apart")
    func texts() throws {
        let kept = KeptNamesApproval(names: try Self.proposal().names, term: .since(Date(timeIntervalSince1970: 1_798_700_000)))
        #expect(NamesApprovalText.waiting(NamesApprovalState(), work: false) == nil)
        #expect(NamesApprovalText.waiting(NamesApprovalState(waiting: try Self.proposal()), work: false) == NamesApprovalText.waiting)
        #expect(NamesApprovalText.waiting(NamesApprovalState(waiting: try Self.proposal(reason: .settings), kept: [kept]), work: false) == NamesApprovalText.waitingWithKept)
        #expect(NamesApprovalText.waiting(NamesApprovalState(waiting: try Self.proposal(reason: .gateways), kept: [kept]), work: false) == NamesApprovalText.otherServer)
        #expect(NamesApprovalText.waiting(NamesApprovalState(waiting: try Self.proposal(reason: .takenBack)), work: false) == NamesApprovalText.takenBack)
        #expect(NamesProposal.Reason(.takenBack) == .takenBack && NamesProposal.Reason(.first) == .first)
        #expect(NamesApprovalText.waiting(NamesApprovalState(waiting: try Self.proposal(inUse: true), kept: [kept]), work: true) == NamesApprovalText.inUse)
        // Covered is not working: another VPN can have the names.
        #expect(NamesApprovalText.waiting(NamesApprovalState(waiting: try Self.proposal(inUse: true), kept: [kept]), work: false) == NamesApprovalText.covered)
        #expect(NamesApprovalText.approved(try Self.proposal(inUse: true), work: true) != NamesApprovalText.approved(try Self.proposal(inUse: true), work: false))
        // One line says what to do, never two.
        #expect(NamesApprovalState(kept: [kept]).asksForNewConnection(true) && !NamesApprovalState(kept: [kept]).asksForNewConnection(false))
        #expect(!NamesApprovalState(waiting: try Self.proposal()).asksForNewConnection(true) && !NamesApprovalState(isUnreadable: true).asksForNewConnection(true))
        #expect(try !NamesApprovalState(kept: [kept], reconnect: .init(attempt: AttemptID(), names: kept.names, token: Self.proposal().token, answer: NamesAnswerID())).asksForNewConnection(true))
        let earlier = KeptNamesApproval(names: kept.names, term: .until(Date(timeIntervalSince1970: 1_799_300_000)))
        #expect(NamesApprovalText.kept(kept).hasPrefix("Approved on "))
        #expect(NamesApprovalText.kept(earlier).hasPrefix("Approved until "))
        // Told apart only where there are several.
        var current = kept
        current.isCurrent = true
        #expect(NamesApprovalText.kept(current) == NamesApprovalText.kept(kept) && NamesApprovalText.kept(current, isOnly: false).hasSuffix(", for this connection"))
        #expect(NamesApprovalText.kept(kept, isOnly: false) == NamesApprovalText.kept(kept))
        let all = NamesApprovalReview.Note.allCases.map(NamesApprovalText.note)
        #expect(Set(all).count == all.count && !all.contains { $0.localizedCaseInsensitiveContains("protected") })
    }

    private struct Kept: HelperNamesService {
        var reading = EngineCallOutcome<DNSApprovalResult>.failed(.unavailable)
        var withdrawal = EngineCallOutcome<DNSWithdrawResult>.failed(.unavailable)
        func namesApproval(of profileID: ProfileID) async -> EngineCallOutcome<DNSApprovalResult> { reading }
        func withdrawNames(of profileID: ProfileID) async -> EngineCallOutcome<DNSWithdrawResult> { withdrawal }
    }

    @Test("the helper's answers about what is kept")
    func helperReading() async throws {
        let shown = try Self.proposal(inUse: true)
        let names = try DNSApprovalNames(servers: shown.names.servers, gatewayDomains: shown.names.gatewayNames, profileDomains: shown.names.addedNames)
        let endpoints = [try VPNEndpoint(host: "vpn.example.com", port: 443), try VPNEndpoint(host: "vpn2.example.com", port: 8443)]
        let key = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        let gateways = try #require(ProfileGateways(endpoints: endpoints, keys: [key])), one = try #require(ProfileGateways(endpoints: [endpoints[0]], keys: [key]))
        let result = DNSApprovalResult(
            approvals: [try .init(names: names, gateways: gateways, isCurrent: true, approvedAt: 1_798_700_000, expiresAt: nil),
                        try .init(names: names, gateways: one, isCurrent: false, approvedAt: nil, expiresAt: 1_799_300_000)],
            proposal: .init(digest: shown.token, names: names, gateways: gateways, reason: .settings, inUse: true))
        func listed(_ endpoints: [VPNEndpoint]) -> ApprovedNames {
            var listed = shown.names
            (listed.gateways, listed.keys) = (endpoints, [key])
            return listed
        }
        let reading = try await HelperNamesApproval(helper: Kept(reading: .success(result))).read(for: ProfileID())
        #expect(reading.waiting == NamesProposal(token: shown.token, names: listed(endpoints), isInUse: true, reason: .settings))
        #expect(reading.kept == [
            KeptNamesApproval(names: listed(endpoints), term: .since(Date(timeIntervalSince1970: 1_798_700_000)), isCurrent: true),
            KeptNamesApproval(names: listed([endpoints[0]]), term: .until(Date(timeIntervalSince1970: 1_799_300_000))),
        ])
        let older = try await HelperNamesApproval(helper: Kept(reading: .failed(.protocolError(.unknownOperation)))).read(for: ProfileID())
        #expect(older == NamesApprovalReading(isSupported: false))
        await #expect(throws: NamesApprovalUnavailable()) { _ = try await HelperNamesApproval(helper: Kept()).read(for: ProfileID()) }
    }

    @Test("the helper's answers to taking back", arguments: [
        (EngineCallOutcome<DNSWithdrawResult>.success(.withdrawn), NamesTakeBackAnswer.done), (.success(.absent), .done),
        (.success(.cleaningUp), .cleaningUp), (.success(.notSaved), .failed), (.failed(.unavailable), .failed),
        (.failed(.protocolError(.invalidRequest)), .failed), (.failed(.protocolError(.unknownOperation)), .notSupported),
    ])
    func helperTakeBack(outcome: EngineCallOutcome<DNSWithdrawResult>, answer: NamesTakeBackAnswer) async {
        #expect(await HelperNamesApproval(helper: Kept(withdrawal: outcome)).takeBack(for: ProfileID()) == answer)
    }

    @Test("an older helper ends a deletion, but never says that an approval was taken back")
    func olderHelper() async throws {
        let b = try await Self.bench(try Self.proposal())
        defer { try? FileManager.default.removeItem(at: b.base) }
        await b.review.start()
        await b.review.approve()
        await b.helper.set { $0.takeBackAnswer = .notSupported }
        #expect(await NamesApprovalCleanup.isGone(b.profile.id, approvals: b.helper, status: FixedHelperStatusSource(FixedHelperStatusSource.ready)))
        await b.helper.set { $0.record = nil; $0.isSupported = false }
        await b.model.takeBackNamesApproval(b.profile.id)
        #expect(b.model.namesApprovals[b.profile.id]?.takeBackProblem == .failed)
    }

    @Test("without a connection there is nothing to approve")
    func noAttempt() async throws {
        let b = try await Self.bench(nil)
        defer { try? FileManager.default.removeItem(at: b.base) }
        let live = HelperNamesApproval(helper: Kept())
        for attempt in [nil, AttemptID()] {
            #expect(await live.approve(try Self.proposal(), for: b.profile.id, attempt: attempt, answer: NamesAnswerID(), through: b.model.coordinator) == .notCurrent)
        }
    }

    @Test("macOS's answers", arguments: [
        (LAError.userCancel, OwnerConfirmationResult.cancelled), (.systemCancel, .cancelled), (.appCancel, .cancelled),
        (.authenticationFailed, .notConfirmed), (.passcodeNotSet, .noPassword), (.notInteractive, .unavailable), (.invalidContext, .unavailable),
    ])
    func systemAnswers(code: LAError.Code, result: OwnerConfirmationResult) {
        #expect(SystemOwnerConfirmation.result(of: LAError(code)) == result)
        #expect(SystemOwnerConfirmation.result(of: nil) == .unavailable)
    }

    /// The command line tool, a reconnect and everything else have no way to a yes.
    @Test("only the review can send a yes, and only the profile's page opens one")
    func whoCanApprove() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let expected = [
            "service.approve(": ["NamesApprovalReview.swift"], "ownerConfirmation.confirm(": ["NamesApprovalReview.swift"],
            " NamesApprovalReview(": ["ProfileDetailView.swift"], "review.approve()": ["NamesApprovalView.swift", "ServerKeyReviewView.swift"],
            "namesApproval.approve(": [], "coordinator.approveNames(": ["HelperNamesApproval.swift"], "SystemOwnerConfirmation()": ["AppComposition.swift"],
        ] as [String: Set<String>]
        var found: [String: Set<String>] = expected.mapValues { _ in [] }
        let files = try #require(FileManager.default.enumerator(at: root.appendingPathComponent("Sources"), includingPropertiesForKeys: nil))
        for case let file as URL in files where file.pathExtension == "swift" {
            let text = try String(contentsOf: file, encoding: .utf8)
            for call in expected.keys where text.contains(call) { found[call, default: []].insert(file.lastPathComponent) }
        }
        #expect(found == expected)
    }
}
