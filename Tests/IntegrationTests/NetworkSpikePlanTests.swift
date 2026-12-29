import Foundation
import PrivilegedLaneProtocol
import Testing

struct NetworkSpikePlanTests {
    @Test("the offline check names the interfaces still up, sorted, with only safe characters")
    func offlineInterfacesStillUp() {
        #expect(NetworkSpikeOfflinePhase.interfacesStillUp([]) == nil)
        #expect(NetworkSpikeOfflinePhase.interfacesStillUp(["en5", "bridge0", "en0"])
            == "Offline phase needs physical networking down; still up: bridge0, en0, en5")
        #expect(NetworkSpikeOfflinePhase.interfacesStillUp(["en\u{1B}[2J", "\u{E9}n1"])
            == "Offline phase needs physical networking down; still up: en??2J, ?n1")
    }

    @Test("sanitizer recipe runs the forking suites serially, then their exact complement, as two sequential instrumented phases")
    func sanitizerRecipeUsesSharedExactPartition() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let taskfile = try String(contentsOf: root.appendingPathComponent("Taskfile.yml"), encoding: .utf8)
        let start = try #require(taskfile.range(of: "  test:tsan:\n"))
        let end = try #require(taskfile.range(of: "  test:engine-driver:\n", range: start.upperBound..<taskfile.endIndex))
        let recipe = String(taskfile[start.lowerBound..<end.lowerBound])
        let lines = recipe.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }
        #expect(lines.filter { $0.hasPrefix("- ") } == [
            "- task: test:engine-driver",
            "- swift test --sanitize=thread --no-parallel --filter {{.TSAN_FORK_SELECTOR | shellQuote}}",
            "- SWT_EXPERIMENTAL_MAXIMUM_PARALLELIZATION_WIDTH=8 swift test --skip-build --sanitize=thread --skip {{.TSAN_FORK_SELECTOR | shellQuote}}"])
        let selector = "^(ZeoVPNHelperCoreTests[.]LaunchShimTests|SessionBrokerTests[.]FixtureLaunchTests)/"
        #expect(lines.filter { $0.hasPrefix("TSAN_FORK_SELECTOR:") } == ["TSAN_FORK_SELECTOR: '\(selector)'"])
        #expect(!recipe.contains("ignore_error") && !recipe.contains("deps:") && !recipe.contains("TSAN_OPTIONS"))
        let regex = try NSRegularExpression(pattern: selector)
        for (id, selected) in [
            ("ZeoVPNHelperCoreTests.LaunchShimTests/anUnprivilegedSweeperEndsWithTheGroupsStatus()", true),
            ("ZeoVPNHelperCoreTests.OtherLaunchShimTests/notTheSuite()", false),
            ("OtherTests.LaunchShimTests/notTheModule()", false),
            ("SessionBrokerTests.FixtureLaunchTests/readinessLinesThatArriveAfterTheDeadlineDoNotCount()", true),
            ("SessionBrokerTests.FixtureReadinessTests/theSlotTuplesAreFixed()", false),
            ("OtherTests.FixtureLaunchTests/notTheModule()", false),
            ("IntegrationTests.NetworkSpikePlanTests/sanitizerRecipeUsesSharedExactPartition()", false)] {
            #expect((regex.firstMatch(in: id, range: NSRange(id.startIndex..., in: id)) != nil) == selected)
        }
    }

    @Test("matrix dispatches every executable case once and keeps the excluded primary candidate inferred")
    func coverageAndMethods() throws {
        let cases = NetworkSpikePlan.online + NetworkSpikePlan.offline + NetworkSpikePlan.defaults
        #expect(Set(cases).count == cases.count)
        #expect(Set(cases) == Set(NetworkSpikeCase.allCases).subtracting([.overridePrimary]))
        #expect(Set(cases.map(\.measurement)) == Set(NetworkSpikeMeasurement.allCases))
        #expect(NetworkSpikePlan.offline == [.dnsOnlyOffline, .dnsWithIPv4Offline])
        #expect(NetworkSpikePlan.defaults == [.emptyMatchDefault, .unmatchedDefault])
        for caseID in cases {
            for method in NetworkSpikePlan.methods(for: caseID) {
                let value = try NetworkSpikeCaseRequest(caseID: caseID, method: method, uid: 501, gid: 20)
                #expect(try NetworkSpikeWorkerMessage.decode(NetworkSpikeWorkerMessage.runCase(value).frame()) == .runCase(value))
            }
        }
        #expect(throws: NetworkSpikeValidationError.schema) {
            try NetworkSpikeCaseRequest(caseID: .helperKill, method: .getaddrinfo, uid: 501, gid: 20)
        }
        for (uid, gid) in [(UInt32(0), UInt32(0)), (34_000, 20), (501, 0)] {
            #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeCaseRequest(caseID: .serverSilent, method: .getaddrinfo, uid: uid, gid: gid) }
        }
    }

    @Test("omitted selection preserves the full matrix and canonical batch union covers each case once")
    func batchCompleteness() throws {
        let full = try NetworkSpikeBatchSelection(arguments: [])
        #expect(full.isFullMatrix)
        #expect(full.online == NetworkSpikePlan.online)
        #expect(full.offline == NetworkSpikePlan.offline)
        #expect(full.defaults == NetworkSpikePlan.defaults)
        #expect(full.record.inferredCases == [.overridePrimary])
        // Primary batches partition the cases; subset selectors only repeat members of primary batches.
        let members = NetworkSpikeBatch.allCases.filter { !NetworkSpikeBatch.subsets.contains($0) }.flatMap(\.cases)
        #expect(members.count == Set(members).count)
        #expect(NetworkSpikeBatch.subsets == [.guardWithdrawal, .guardTCPCalibratedPilot, .guardTCPNewAttempts])
        #expect(Set(NetworkSpikeBatch.guardTCPNewAttempts.cases)
            .isSubset(of: Set(NetworkSpikeBatch.guardTCP.cases + NetworkSpikeBatch.guardTCPDetach.cases)))
        #expect(Set(NetworkSpikeBatch.guardWithdrawal.cases).isSubset(of: Set(NetworkSpikeBatch.guardConfinement.cases)))
        #expect(Set(members) == Set(NetworkSpikeCase.allCases).subtracting([.overridePrimary]))
        let union = try NetworkSpikeBatchSelection(arguments: ["--batches", NetworkSpikeBatch.allCases.map(\.rawValue).joined(separator: ",")])
        #expect(union.online == full.online && union.offline == full.offline && union.defaults == full.defaults)
        #expect(!union.isFullMatrix)
    }

    @Test("batch union is canonical and duplicates never dispatch a case twice")
    func batchUnion() throws {
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "empty-default,silent,publication,silent"])
        #expect(selection.batches == [.publication, .silent, .emptyDefault])
        #expect(selection.online == [.dnsOnlyOnline, .dnsWithIPv4Online, .serverSilent])
        #expect(selection.offline.isEmpty)
        #expect(selection.defaults == [.emptyMatchDefault])
        #expect(selection.reportsOverridePrimary)
        let expected: [(NetworkSpikeBatch, [NetworkSpikeCase])] = [
            (.publication, [.dnsOnlyOnline, .dnsWithIPv4Online]),
            (.positive, [.serverPositive]), (.silent, [.serverSilent]), (.failure, [.serverFailure]),
            (.negative, [.serverNegative]), (.unreachable, [.serverUnreachable]), (.truncation, [.udpTruncation]),
            (.resolverOptions, [.implicitSearch, .emptySearch, .dnsInterfaceScope]),
            (.matchDomainsNoSearch, [.matchDomainsNoSearch]),
            (.resolverSelection, [.nestedDomains, .equalDomainOrder]), (.negativeCache, [.cachedNegative]),
            (.storeLifetime, [.sameSessionReplacement, .otherSessionReplacement]), (.detach, [.normalDetach]),
            (.helperKill, [.helperKill]), (.lanPrefix, [.equalLANPrefix]),
            (.lanPrefix7b, [.lanEqualAssignFirst, .lanEqualTunnelFirst, .lanCoveringAssignFirst, .lanCoveringTunnelFirst,
                            .lanSpecificAssignFirst, .lanSpecificTunnelFirst]),
            (.lanPrefix7c, [.lanProbeTunnelControl, .lanProbeLANControl, .lanUnsplitAssignFirst, .lanUnsplitTunnelFirst,
                            .lanSplitAssignFirst, .lanSplitTunnelFirst, .lanSplitExactChildTunnelFirst]),
            (.confinement, [.scopedServerWithdrawn, .scopedServerWithdrawnIPv6, .scopedTunnelDetached, .scopedTunnelDetachedIPv6,
                            .scopedPublisherClosed, .scopedReplacementHandover]),
            (.trustedConfinement, [.trustedServerWithdrawn, .trustedServerWithdrawnIPv6, .trustedTunnelDetached, .trustedTunnelDetachedIPv6]),
            (.guardConfinement, [.guardServerWithdrawn, .guardTunnelDetached]), (.guardWithdrawal, [.guardServerWithdrawn]),
            (.tcpWorking, [.tcpWorking]), (.guardTCP, [.guardTCPAttempt, .guardTCPStream]),
            (.guardTCPDetach, [.guardTCPAttemptDetached, .guardTCPStreamDetached]),
            (.tcpHoldHealthy, [.tcpHoldHealthyAttempt, .tcpHoldHealthyStream]),
            (.guardTCPRetry, [.guardTCPStreamRetry]),
            (.guardTCPCalibrated, [.guardTCPStreamCalibrated1, .guardTCPStreamCalibrated2, .guardTCPStreamCalibrated3]),
            (.guardTCPCalibratedPilot, [.guardTCPStreamCalibrated1]),
            (.tcpSourceProbe, [.tcpSourceProbe]),
            (.guardTCPNewAttempts, [.guardTCPAttempt, .guardTCPAttemptDetached]),
            (.guardCoexistence, [.guardCoexistence]),
            (.guardNeighbour, [.guardNeighbour]),
            (.guardReplacement, [.replacementChangedServer, .replacementReadinessFails]),
            (.publicationMarker, [.publicationMarker1, .publicationMarker2, .publicationMarker3]),
            (.configuredBoundary, [.configuredBoundary1, .configuredBoundary2, .configuredBoundary3]),
            (.readinessBoundary, [.readinessBoundary1, .readinessBoundary2, .readinessBoundary3, .readinessBoundary4, .readinessBoundary5]),
            (.offlinePublication, [.dnsOnlyOffline, .dnsWithIPv4Offline]),
            (.emptyDefault, [.emptyMatchDefault]), (.unmatchedDefault, [.unmatchedDefault])]
        #expect(expected.map { $0.0 } == NetworkSpikeBatch.allCases)
        for (batch, cases) in expected {
            let single = try NetworkSpikeBatchSelection(arguments: ["--batches", batch.rawValue])
            #expect(single.record.cases == cases)
            #expect(batch.cases == cases)
            #expect(single.reportsOverridePrimary == (batch == .emptyDefault || batch == .unmatchedDefault))
            for caseID in single.record.cases {
                #expect(!NetworkSpikePlan.methods(for: caseID).isEmpty)
            }
        }
    }

    @Test("selection refuses invalid or empty CLI without reflecting untrusted text")
    func batchRefusals() throws {
        for arguments in [["--batches"], ["--batches", ""], ["--batches", ","],
                          ["--batches", "silent,"], ["--batches", ",silent"], ["--batches", "silent,,failure"],
                          ["--batches", "silent,unknown"], ["--batches", " silent"], ["--batches", "SILENT"],
                          ["--batches", "silent\n"], ["--batches", "$(false)"], ["--batches=silent"],
                          ["--batches", "silent", "--batches", "failure"], ["--unknown", "silent"],
                          ["--batches", String(repeating: "a", count: 1025)]] {
            #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeBatchSelection(arguments: arguments) }
        }
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "silent"])
        let object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(selection.record)) as? [String: Any])
        #expect(object["scope"] as? String == "selection")
        #expect(object["batches"] as? [String] == ["silent"])
        #expect(object["cases"] as? [String] == [NetworkSpikeCase.serverSilent.rawValue])
        #expect(object["inferredCases"] as? [String] == [])
        #expect(object["fullMatrix"] as? Bool == false)
    }

    @Test("online preflight acknowledgement requires an explicit online-only selection")
    func onlinePreflightAcknowledgement() throws {
        #expect(!(try NetworkSpikeBatchSelection(arguments: [])).onlinePreflightConfirmed)
        #expect(!(try NetworkSpikeBatchSelection(arguments: ["--batches", "silent"])).onlinePreflightConfirmed)
        for batch in NetworkSpikeBatch.allCases {
            let arguments = ["--batches", batch.rawValue, "--online-preflight-confirmed"]
            if batch.cases.allSatisfy({ NetworkSpikePlan.online.contains($0) }) {
                let selection = try NetworkSpikeBatchSelection(arguments: arguments)
                #expect(selection.onlinePreflightConfirmed && selection.record.onlinePreflightConfirmed)
                #expect(!selection.isFullMatrix && selection.offline.isEmpty && selection.defaults.isEmpty)
            } else {
                #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeBatchSelection(arguments: arguments) }
            }
        }
        for arguments in [["--online-preflight-confirmed"], ["--batches", "", "--online-preflight-confirmed"],
                          ["--batches", "detach,offline-publication", "--online-preflight-confirmed"],
                          ["--batches", "detach,empty-default", "--online-preflight-confirmed"],
                          ["--batches", "detach,unmatched-default", "--online-preflight-confirmed"],
                          ["--batches", "detach", "--online-preflight-confirmed", "--online-preflight-confirmed"],
                          ["--online-preflight-confirmed", "--batches", "detach"]] {
            #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeBatchSelection(arguments: arguments) }
        }
    }

    @Test("progress uses fixed operational identifiers without measurement claims")
    func progressSchema() throws {
        let record = NetworkSpikeProgressRecord(.caseStart, caseID: .normalDetach, method: .routingSocket)
        let object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(record)) as? [String: Any])
        #expect(Set(object.keys) == ["schemaVersion", "scope", "event", "caseID", "method"])
        #expect(object["scope"] as? String == "progress")
        #expect(object["event"] as? String == "caseStart")
        #expect(object["caseID"] as? String == "normalDetach")
        let source = try laneSource("RootNetworkSpikeSession.swift")
        #expect(source.contains("guard foreground == getpgrp() else { throw GuardFailure.backgroundTerminal }"))
        #expect(source.contains("if !selection.onlinePreflightConfirmed { guard try spikePrompt("))
        #expect(source.contains("try networkSpikePreflight(selection: selection, cancellation: cancellation)"))
        #expect(source.contains("fcntl(descriptor, F_SETFL, flags | O_NONBLOCK)"))
        #expect(source.contains("defer { if flags & O_NONBLOCK == 0 { _ = fcntl(descriptor, F_SETFL, flags) } }"))
        #expect(source.contains("encoded.count < 512"))
        #expect(source.contains("if restored { networkSpikeProgress(.sessionComplete) }"))
        #expect(source.contains("networkSpikeProgress(NetworkSpikeProgress.baselineResult(difference))"))
        #expect(source.components(separatedBy: "try NetworkSpikeProgress.afterSuccess(").count == 4)
        for event in ["caseStart", "caseComplete", "cleanupStart", "cleanupComplete", "baselineVerificationStart", "baselineVerificationComplete", "sessionComplete"] {
            #expect(source.contains("networkSpikeProgress(." + event))
        }
    }

    @Test("baseline and cleanup failures never emit successful completion")
    func progressFailureCompletion() throws {
        for difference in [NetworkSpikeBaselineDifference.unchanged, .foreignResolverOnly, .protectedStateChanged] {
            var events: [NetworkSpikeProgress] = [.baselineVerificationStart]
            _ = NetworkSpikeProgress.afterSuccess({ difference }, completed: { events.append(.baselineResult($0)) })
            #expect(events.last == (difference == .unchanged ? .baselineVerificationComplete : .baselineNotRestored))
            if difference != .unchanged { #expect(!events.contains(.baselineVerificationComplete)) }
        }
        enum Failure: Error, CaseIterable { case observation, removal, verification }
        for failure in Failure.allCases {
            var events: [NetworkSpikeProgress] = [.cleanupStart]
            var verified = false
            #expect(throws: Failure.self) {
                try NetworkSpikeProgress.afterSuccess({
                    if failure == .observation { throw failure }
                    if failure == .removal { throw failure }
                    if failure == .verification { throw failure }
                    verified = true
                }, completed: { _ in events += [.baselineVerificationComplete, .cleanupComplete, .sessionComplete] })
            }
            #expect(!verified)
            #expect(events == [.cleanupStart])
            var baselineEvents: [NetworkSpikeProgress] = [.baselineVerificationStart]
            #expect(throws: Failure.self) {
                try NetworkSpikeProgress.afterSuccess({ () throws -> NetworkSpikeBaselineDifference in throw failure },
                    completed: { baselineEvents.append(.baselineResult($0)) })
            }
            #expect(baselineEvents == [.baselineVerificationStart])
        }
        var success: [NetworkSpikeProgress] = []
        NetworkSpikeProgress.afterSuccess({}, completed: { _ in success += [.baselineVerificationComplete, .cleanupComplete] })
        #expect(success == [.baselineVerificationComplete, .cleanupComplete])
    }

    private func laneSource(_ name: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent("Tests/PrivilegedLane/" + name), encoding: .utf8)
            .components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }.joined(separator: " ")
    }

    @Test("actual session dispatch and prompts use the selection, not the whole matrix")
    func dispatchUsesSelection() throws {
        // Source guards cover the root-only call sites without running network code.
        let source = try laneSource("RootNetworkSpikeSession.swift")
        for required in ["try run(selection.online)", "do { try run(selection.offline) }",
                         "let offline = try !selection.offline.isEmpty && spikePrompt(",
                         "} else { try skipped(selection.offline) }", "for candidate in selection.defaults {",
                         "if selection.reportsOverridePrimary {", "try networkSpikePrint(selection.record)"] {
            #expect(source.contains(required), "session selection call site missing: \(required)")
        }
        for phase in ["online", "offline", "defaults"] {
            #expect(!source.contains("NetworkSpikePlan." + phase), "session bypasses selection for \(phase)")
        }
    }

    @Test("failure controls and cached-name dependencies remain inside each selected worker case")
    func controlsStayInCase() throws {
        let source = try laneSource("RootNetworkSpikeCase.swift")
        #expect(source.contains("if id.measurement == .unreachableServers || id == .tcpWorking { _ = try c.lookup(.unmatched, variant: .physicalControl, seconds: 5) c.captureCovered = c.lastControlValid }"))
        #expect(source.contains("if id == .serverUnreachable { let reachable = try NetworkSpikeDNSConfiguration()"))
        #expect(source.contains("try c.publication(reachable) let control = try c.lookup(variant: .seed, seconds: 10) c.prerequisitesMet = c.lastLookupValid && control.outcome == .firstAnswer && control.fixtureReceiptCount > 0"))
        #expect(source.contains("if (id.measurement == .unreachableServers && id != .serverPositive && id != .serverUnreachable) || id == .tcpWorking { c.services.first?.setMode(.positive) let control = try c.lookup(variant: .seed, seconds: 10) c.prerequisitesMet = c.lastLookupValid && control.outcome == .firstAnswer && control.fixtureReceiptCount > 0 c.services.first?.setMode(modes[id] ?? .positive) }"))
        let cached = try #require(source.range(of: "if id == .cachedNegative {"))
        let end = try #require(source.range(of: "} else {", range: cached.upperBound..<source.endIndex))
        let block = String(source[cached.upperBound..<end.lowerBound])
        for required in ["let query = try networkSpikeNonce()", "variant: .seed, query: query",
                         "variant: .repeatCached, query: query", "repeated.fixtureReceiptCount == 0",
                         "secondary.add(slot: 1", "variant: .moreSpecific, query: query"] {
            #expect(block.contains(required), "cached-negative case dependency missing: \(required)")
        }
        for caseID in [NetworkSpikeCase.serverSilent, .serverFailure, .serverNegative, .serverUnreachable, .udpTruncation] {
            #expect(caseID.measurement == .unreachableServers)
            #expect(NetworkSpikePlan.methods(for: caseID) == NetworkSpikePlan.APIs)
        }
    }

    @Test("confinement is online, runs every API and keeps its controls, seeds and fresh faults in one case")
    func confinementStaysInCase() throws {
        let cases = NetworkSpikeBatch.confinement.cases
        let trusted = NetworkSpikeBatch.trustedConfinement.cases
        #expect(trusted == [.trustedServerWithdrawn, .trustedServerWithdrawnIPv6, .trustedTunnelDetached, .trustedTunnelDetachedIPv6])
        #expect(Set(cases + trusted).count == cases.count + trusted.count)
        #expect(Set((cases + trusted).map(\.measurement)) == [.resolverConfinement])
        #expect(Set(NetworkSpikeCase.allCases.filter { $0.measurement == .resolverConfinement }) == Set(cases + trusted))
        #expect(trusted.allSatisfy { NetworkSpikePlan.online.contains($0) && NetworkSpikePlan.methods(for: $0) == NetworkSpikePlan.APIs })
        let trustedSelection = try NetworkSpikeBatchSelection(arguments: ["--batches", "trusted-confinement", "--online-preflight-confirmed"])
        #expect(trustedSelection.online == trusted && trustedSelection.offline.isEmpty && trustedSelection.defaults.isEmpty)
        #expect(cases.allSatisfy { NetworkSpikePlan.online.contains($0) && NetworkSpikePlan.methods(for: $0) == NetworkSpikePlan.APIs })
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "confinement", "--online-preflight-confirmed"])
        #expect(selection.online == cases && selection.offline.isEmpty && selection.defaults.isEmpty)
        let source = try laneSource("RootNetworkSpikeCase.swift")
        #expect(source.contains("requiresCoverage: [.unreachableServers, .resolverConfinement, .guardConfinement, .workingTCP, .guardTCP, .guardCoexistence].contains(request.caseID.measurement) && variant != .physicalControl"))
        #expect(source.contains("if [.resolverConfinement, .guardConfinement].contains(id.measurement) { try rootNetworkSpikeConfinement(c); return }"))
        let guards = NetworkSpikeBatch.guardConfinement.cases
        #expect(guards == [.guardServerWithdrawn, .guardTunnelDetached] && Set(guards.map(\.measurement)) == [.guardConfinement])
        #expect(Set(NetworkSpikeCase.allCases.filter { $0.measurement == .guardConfinement }) == Set(guards))
        #expect(guards.allSatisfy { NetworkSpikePlan.online.contains($0) && NetworkSpikePlan.methods(for: $0) == NetworkSpikePlan.APIs })
        let guardSelection = try NetworkSpikeBatchSelection(arguments: ["--batches", "guard-confinement", "--online-preflight-confirmed"])
        #expect(guardSelection.online == guards && guardSelection.offline.isEmpty && guardSelection.defaults.isEmpty)
        let withdrawal = try NetworkSpikeBatchSelection(arguments: ["--batches", "guard-withdrawal", "--online-preflight-confirmed"])
        #expect(withdrawal.online == [.guardServerWithdrawn] && withdrawal.record.cases == [.guardServerWithdrawn])
        // Both selectors together still dispatch each case once.
        let both = try NetworkSpikeBatchSelection(arguments: ["--batches", "guard-withdrawal,guard-confinement", "--online-preflight-confirmed"])
        #expect(both.online == guards && both.record.cases == guards && both.batches == [.guardConfinement, .guardWithdrawal])
        // Control first, guard installed only after the path is restored, never removed by the worker.
        let control = try #require(source.range(of: "let control = try phase(identity, scoped, seed: .unscopedSeed"))
        let install = try #require(source.range(of: "_ = try RootNetworkSpikeGuard.add(guardIdentity, channel: channel)"))
        let restored = try #require(source.range(of: "try fresh()", range: control.upperBound..<source.endIndex))
        #expect(control.upperBound < restored.lowerBound && restored.upperBound < install.lowerBound)
        // Withdrawal's between-phase reset: the control's tunnel must be gone with its
        // route freshly absent before any new tunnel or guard; a failed reset stops the case.
        let retire = try #require(source.range(of: "let gone = try c.detach(interface)", range: control.upperBound..<source.endIndex))
        let reset = try #require(source.range(of: "variant: .guardReset, disposition: reset.disposition) guard reset.proceed else { throw RootNetworkSpikeFailure.worker }",
                                              range: retire.upperBound..<source.endIndex))
        #expect(retire.upperBound < reset.lowerBound && reset.upperBound < restored.lowerBound)
        #expect(source.contains("let reset = NetworkSpikeInterpretation.betweenPhaseReset(state: RootNetworkSpikeRoutes.observe(route), interfaceGone: gone)"))
        // Earlier tunnels stay counted, and the withdrawal fault removes only the route.
        #expect(!source.contains("fixtures.remove"))
        let fault = try #require(source.range(of: "} else { try channel.remove(sequence: routeSequence, resource: .route(route)) {"))
        let lookup = try #require(source.range(of: "let entering = try paths(.beforeLookup, variant: variant)", range: fault.upperBound..<source.endIndex))
        #expect(!source[fault.upperBound..<lookup.lowerBound].contains("c.detach"))
        #expect(!source.contains("RootNetworkSpikeGuard.remove"))
        let start = try #require(source.range(of: "private func rootNetworkSpikeConfinement("))
        let end = try #require(source.range(of: "private func rootNetworkSpikeLAN(", range: start.upperBound..<source.endIndex))
        let block = String(source[start.upperBound..<end.lowerBound])
        // No repeated query nonce anywhere in the batch: a cache cannot answer a fault lookup.
        #expect(!block.contains("query:"))
        for required in ["c.tunnel(server: .second, routes: [])", "NetworkSpikeRouteIdentity(prefix: prefix, interface: tunnel)",
                         "_ = try c.lookup(.unmatched, variant: .physicalControl, seconds: 5) c.captureCovered = c.lastControlValid",
                         "NetworkSpikeDNSConfiguration(server: .second, family: family, interface: interface, productShape: true, confirmedService: trusted)",
                         "let trusted = [NetworkSpikeCase.trustedServerWithdrawn, .trustedServerWithdrawnIPv6, .trustedTunnelDetached, .trustedTunnelDetachedIPv6].contains(id)",
                         "let seeded = try seed(seedVariant) let rendered = try rendering(configuration, variant: seedVariant)",
                         "let entering = try paths(.beforeLookup, variant: variant)", "if entering.tunnelPathSurvives { observed = false }",
                         "let leaving = try paths(.afterLookup, variant: variant) if leaving.tunnelPathSurvives { observed = false }",
                         "pathLost: observed && entering.pathLost && leaving.pathLost",
                         "_ = try paths(.beforePublication, variant: .scopedSeed) let entry = try publisher.add(slot: 0",
                         "_ = try paths(.afterSeed, variant: seedVariant)",
                         "scoped: live ? lookup(scope: interface.index) : nil",
                         "(interface, routeSequence, route) = try fixture() fixtures.append(interface)",
                         "return trusted || guarded ? .unscoped(excluding: fixtures) : .any",
                         "separated = !lingering", "controlSeparated: separated)",
                         "try store.remove(sequence: entry.0, identity: entry.1, channel: channel) try key(entry.1, variant: .unscopedSeed)",
                         "control = try c.store().add(slot: 1, value: .dns(unscoped), channel: channel).1",
                         "control = try store.replace(previous: entry.0, old: entry.1, value: .dns(unscoped), channel: channel).1",
                         "NetworkSpikeDNSConfiguration(server: .second, family: family, productShape: true)",
                         "c.prerequisitesMet = c.lastLookupValid && control.outcome == .secondAnswer && control.fixtureReceiptCount > 0",
                         "let seeded = try seed(seedVariant)", "if !observed { c.prerequisitesMet = false } try around?(.beforeLookup) let before = try read(identity, configuration, variant: variant)",
                         "observed = result == (.routePurged, .observed)", "observed = RootNetworkSpikeRoutes.observe(route) == .absent",
                         "let extended = guarded && c.request.method == .dscacheutil let lookupSeconds = extended ? NetworkSpikeFaultLookupDriver.extendedLookupSeconds : 60",
                         "let before = try read(identity, configuration, variant: variant) let lookup = try c.lookup(variant: variant, seconds: lookupSeconds, queryTimeline: extended) let captureValid = c.lastCaptureValid, fixtureValid = c.lastFixtureValid let after = try read(identity, configuration, variant: variant)",
                         "keyBracketed: NetworkSpikeInterpretation.keyBracketed(before: before, after: after)",
                         "publicationBracketed: NetworkSpikeInterpretation.publicationBracketed(before: before, after: after)",
                         "server: address, scope: scope(configuration))",
                         "let scopedPhase = try phase(entry.1, scoped, seed: .scopedSeed, fault: detach ? .scopedDetached : .scopedWithdrawn)",
                         "let unscopedPhase = try phase(control, unscoped, seed: .unscopedSeed, fault: detach ? .unscopedDetached : .unscopedWithdrawn)",
                         "let gone = try c.detach(interface)", "(interface, routeSequence, route) = try fixture()",
                         "try key(entry.1, variant: .publisherOpen) publisher.close() let closed = ContinuousClock.now try key(entry.1, variant: .publisherClosing, since: closed) _ = try c.lookup(variant: .publisherClosing) try key(entry.1, variant: .publisherClosed, awaitRemoval: true, since: closed) _ = try c.lookup(variant: .publisherClosed)",
                         "for identity in slots { try key(identity, variant: variant) } let count = try c.publication(scoped, variant: variant, attempts: 1)",
                         "store.add(slot: 1, value: .dns(scoped)", "store.add(slot: 2, value: .dns(scoped)",
                         "try c.emit(verdict.0, variant: .confinementVerdict, disposition: verdict.1)"] {
            #expect(block.contains(required), "confinement dependency missing: \(required)")
        }
        #expect(source.contains("!retiredUnits.contains($0)"))
    }

    @Test("resolver publication requires domain and server in the same block and exact search names")
    func publication() {
        let text = """
        resolver #1
          domain   : a.test
          nameserver[0] : 198.51.100.53
          search domain[0] : lab.a.test
        resolver #2
          domain : b.test
          nameserver[0] : 203.0.113.53
        resolver #3
          domain : lab.a.test
          nameserver[0] : 2001:db8::54
        """
        let snapshot = NetworkSpikeResolverSnapshot(text)
        #expect(snapshot.contains(domain: "a.test", server: "198.51.100.53"))
        #expect(!snapshot.contains(domain: "a.test", server: "203.0.113.53"))
        #expect(snapshot.contains(domain: "lab.a.test", server: "2001:db8::54"))
        #expect(snapshot.contains(domain: nil, server: "198.51.100.53"))
        #expect(!snapshot.contains(domain: nil, server: "198.51.100.5"))
        #expect(snapshot.searches("lab.a.test"))
        #expect(!snapshot.searches("a.test"))
        #expect(snapshot.count(domain: "a.test", server: "198.51.100.53") == 1)
        #expect(snapshot.count(domain: "a.test", server: "203.0.113.53") == 0)
        let repeated = NetworkSpikeResolverSnapshot(text + "\nresolver #4\n  domain : a.test\n  nameserver[0] : 198.51.100.53\n")
        #expect(repeated.count(domain: "a.test", server: "198.51.100.53") == 2)
    }

    @Test("receipt deltas isolate repeated lookup windows and refuse decreasing counters")
    func receiptDeltas() throws {
        var counts = NetworkSpikeFixtureCounts()
        try counts.account(.init(result: .udpQuery(type: 1, response: nil), targetsFixture: true))
        let first = counts
        try counts.account(.init(result: .tcpSYN, targetsFixture: true))
        let delta = try counts.delta(from: first)
        #expect(delta.udpQueries == 0 && delta.tcpSYNs == 1)
        #expect(try first.adding(delta) == counts)
        #expect(throws: NetworkSpikeValidationError.count) { try first.delta(from: counts) }
    }
}
