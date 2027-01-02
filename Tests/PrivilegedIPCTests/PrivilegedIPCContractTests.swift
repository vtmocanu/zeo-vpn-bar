import Foundation
import Security
import TestFolders
import Testing
import VPNCore
@testable import PrivilegedIPC

private let canonicalUUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

@Test
func wireContractFreezesEnvelopeAndLimits() {
    #expect(PrivilegedIPCWireContract.wireEnvelopeVersion == 1)
    #expect(PrivilegedIPCWireContract.negotiationProtocolVersion == 0)
    // Routes and names have a provisional version, 0x7F12 since that
    // traffic can be tested through the VPN before it moves. v1 and v2 are for older apps and helpers.
    // A build with OpenVPN offers a flavour of its own beside its base.
    #expect(PrivilegedIPCWireContract.routeSliceProtocolVersion == 0x7F12)
    #expect(PrivilegedIPCWireContract.openVPNProtocolVersion == 0x7F92)
    #if ZEOVPN_OPENVPN
    #expect(PrivilegedIPCWireContract.supportedProtocolVersions == [1, 2, 0x7F12, 0x7F92])
    #else
    #expect(PrivilegedIPCWireContract.supportedProtocolVersions == [1, 2, 0x7F12])
    #endif
    #expect(PrivilegedIPCWireContract.maximumFrameBytes == 65_536)
    #expect(PrivilegedIPCWireContract.maximumNestingDepth == 8)
    #expect(PrivilegedIPCWireContract.maximumObjectMembers == 32)
    #expect(PrivilegedIPCWireContract.maximumArrayElements == 128)
    #expect(PrivilegedIPCWireContract.maximumTotalNodes == 1_024)
    #expect(PrivilegedIPCWireContract.maximumStringBytes == 4_096)
    #expect(PrivilegedIPCWireContract.envelopeKeys == [
        "operation",
        "payload",
        "protocolVersion",
        "requestID",
        "wireEnvelopeVersion",
    ])
    #expect(PrivilegedIPCWireContract.responsePayloadKeys == ["error", "result", "status"])
    #expect(PrivilegedIPCWireContract.errorKeys == ["code", "retryable"])
    #expect(PrivilegedIPCWireContract.lifecycleLeaseResultKeys == ["errorCode", "leaseID", "outcome"])
    #expect(PrivilegedIPCOperation.leaseCreate.requestPayloadKeys == ["operationID", "profileID"])
    #expect(PrivilegedIPCOperation.leaseCreate.successResultKeys == ["capability", "leaseID", "outcome"])
    #expect(PrivilegedIPCOperation.error.requestPayloadKeys == nil)
}

@Test
func envelopeTypesKeepCorrelationAndExactlyOneResponseBranch() throws {
    let requestID = try #require(RequestID(rawValue: canonicalUUID))
    let header = PrivilegedIPCEnvelopeHeader(
        protocolVersion: 1,
        operation: .health,
        requestID: requestID
    )
    let request = PrivilegedIPCRequestEnvelope(header: header, payload: HealthRequest())
    #expect(request.header.requestID == requestID)

    let version = try #require(HelperBuildVersion(rawValue: "0.0.1"))
    let health = try HealthResult(mode: .active, buildVersion: version, activeLeaseCount: 0)
    let payload = PrivilegedIPCResponsePayload<HealthResult>.success(health)
    #expect(payload.status == .ok)
    let response = PrivilegedIPCResponseEnvelope(header: header, payload: consume payload)
    #expect(response.header.operation == .health)
}

@Test
func operationAndErrorAllowlistsAreExact() {
    #expect(PrivilegedIPCOperation.allCases.map(\.rawValue) == [
        "negotiate",
        "health",
        "lease.create",
        "lease.query",
        "lease.remove",
        "lease.recover",
        "lifecycle.beginUnregister",
        "lifecycle.cancelUnregister",
        "engine.start",
        "engine.startOpenVPN",
        "engine.status",
        "engine.stop",
        "engine.reconnect",
        "engine.internet",
        "dns.approval",
        "dns.approve",
        "dns.withdraw",
        "error",
    ])
    #expect(!PrivilegedIPCOperation.error.isRequestOperation)
    #expect(PrivilegedIPCOperation.allCases.filter(\.isRequestOperation).map(\.rawValue) == [
        "negotiate",
        "health",
        "lease.create",
        "lease.query",
        "lease.remove",
        "lease.recover",
        "lifecycle.beginUnregister",
        "lifecycle.cancelUnregister",
        "engine.start",
        "engine.startOpenVPN",
        "engine.status",
        "engine.stop",
        "engine.reconnect",
        "engine.internet",
        "dns.approval",
        "dns.approve",
        "dns.withdraw",
    ])
    #expect(PrivilegedIPCErrorCode.allCases.map(\.rawValue) == [
        "invalidRequest",
        "noCommonProtocolVersion",
        "protocolVersionMismatch",
        "notNegotiated",
        "unknownOperation",
        "invalidArgument",
        "conflict",
        "notFound",
        "quiescing",
        "internalFailure",
    ] + routeSliceOnlyErrorCodes)
}

/// Codes for sessions with routes, after the frozen set.
private let routeSliceOnlyErrorCodes = ["routeSliceBusy"]

@Test
func transportErrorsUseFixedDomainCodesAndEmptyMetadata() {
    for code in PrivilegedIPCTransportErrorCode.allCases {
        let error = code.error
        #expect(error.domain == "io.github.vtmocanu.zeo-vpn-bar.xpc.transport")
        #expect(error.code == code.rawValue)
        #expect(error.userInfo.isEmpty)
    }
}

@Test
func nominalIDsAreDistinctCanonicalTypes() throws {
    let requestID = try #require(RequestID(rawValue: canonicalUUID))
    let operationID = try #require(OperationID(rawValue: canonicalUUID))
    let leaseID = try #require(LeaseID(rawValue: canonicalUUID))

    #expect(requestID.rawValue == operationID.rawValue)
    #expect(operationID.rawValue == leaseID.rawValue)
    #expect(RequestID(rawValue: canonicalUUID.uppercased()) == nil)
    #expect(OperationID(rawValue: "00000000-0000-0000-0000-000000000000") == nil)
}

@Test
func negotiationVersionsAreNonzeroUniqueAscendingAndBounded() throws {
    let versions = try SupportedProtocolVersions([1, 3, 7])
    let result = try NegotiateResult(
        selectedProtocolVersion: 7,
        supportedProtocolVersions: versions
    )

    #expect(result.selectedProtocolVersion == 7)
    #expect(throws: PrivilegedIPCContractValidationError.invalidProtocolVersions) {
        try SupportedProtocolVersions([])
    }
    #expect(throws: PrivilegedIPCContractValidationError.invalidProtocolVersions) {
        try SupportedProtocolVersions([0, 1])
    }
    #expect(throws: PrivilegedIPCContractValidationError.invalidProtocolVersions) {
        try SupportedProtocolVersions([2, 1])
    }
    #expect(throws: PrivilegedIPCContractValidationError.invalidProtocolVersions) {
        try SupportedProtocolVersions([1, 1])
    }
    let maximum = try SupportedProtocolVersions((1...16).map(UInt16.init))
    #expect(maximum.values.count == 16)
    #expect(throws: PrivilegedIPCContractValidationError.invalidProtocolVersions) {
        try SupportedProtocolVersions((1...17).map(UInt16.init))
    }
}

@Test
func v1PayloadTypesFreezeOperationOwnership() throws {
    let profileID = try #require(ProfileID(rawValue: canonicalUUID))
    let operationID = try #require(OperationID(rawValue: canonicalUUID))
    let leaseID = try #require(LeaseID(rawValue: canonicalUUID))

    #expect(LeaseCreateRequest.operation == .leaseCreate)
    #expect(LeaseQueryRequest.operation == .leaseQuery)
    #expect(LeaseRemoveRequest.operation == .leaseRemove)
    #expect(LeaseRecoverRequest.operation == .leaseRecover)
    #expect(BeginUnregisterRequest.operation == .lifecycleBeginUnregister)
    #expect(CancelUnregisterRequest.operation == .lifecycleCancelUnregister)

    let create = LeaseCreateRequest(profileID: profileID, operationID: operationID)
    #expect(create.profileID == profileID)
    #expect(create.operationID == operationID)

    let cleanup = LeaseCleanupResult(leaseID: leaseID, outcome: .failed(.ownershipMismatch))
    let unregister = try BeginUnregisterResult(outcome: .partial, leases: [cleanup])
    #expect(unregister.leases == [cleanup])
    _ = try BeginUnregisterResult(
        outcome: .complete,
        leases: [LeaseCleanupResult(leaseID: leaseID, outcome: .removed)]
    )
    #expect(throws: PrivilegedIPCContractValidationError.inconsistentUnregisterOutcome) {
        try BeginUnregisterResult(outcome: .complete, leases: [cleanup])
    }
    #expect(throws: PrivilegedIPCContractValidationError.inconsistentUnregisterOutcome) {
        try BeginUnregisterResult(
            outcome: .partial,
            leases: [LeaseCleanupResult(leaseID: leaseID, outcome: .alreadyAbsent)]
        )
    }
    #expect(throws: PrivilegedIPCContractValidationError.tooManyLeaseResults) {
        try BeginUnregisterResult(
            outcome: .partial,
            leases: Array(repeating: cleanup, count: 129)
        )
    }
}

@Test
func helperHealthFieldsAreBounded() throws {
    let version = try #require(HelperBuildVersion(rawValue: "0.0.1+foundation"))
    let health = try HealthResult(
        mode: .active,
        buildVersion: version,
        activeLeaseCount: 128
    )

    #expect(health.activeLeaseCount == 128)
    #expect(HelperMode.allCases.map(\.rawValue) == ["active", "quiescing"])
    #expect(HelperBuildVersion(rawValue: "bad version") == nil)
    #expect(throws: PrivilegedIPCContractValidationError.invalidActiveLeaseCount) {
        try HealthResult(mode: .active, buildVersion: version, activeLeaseCount: 129)
    }
}

@Test
func leaseCapabilityIsFixedLengthAndRedacted() throws {
    let bytes = [UInt8](repeating: 7, count: LeaseCapability.byteCount)
    let capability = try LeaseCapability(copying: bytes)

    #expect(LeaseCapability.encodedCharacterCount == 43)
    #expect(LeaseCapability.verifierDomain == "zeovpnbar-lease-capability-v1")
    #expect(capability.redactedSummary == "<redacted>")
    #expect(capability.withUnsafeBytes { $0.count } == 32)
    #expect(throws: LeaseCapabilityError.invalidLength) {
        _ = try LeaseCapability(copying: [1, 2, 3])
    }
}

@Test
func codeRequirementsFreezeBilateralIdentifiersAndHardeningClauses() throws {
    #expect(PeerCodeSigningRequirements.appIdentifier == "io.github.vtmocanu.zeo-vpn-bar")
    #expect(PeerCodeSigningRequirements.helperIdentifier == "io.github.vtmocanu.zeo-vpn-bar.helper")
    #expect(PeerCodeSigningRequirements.machServiceName == PeerCodeSigningRequirements.helperIdentifier)
    #expect(PeerCodeSigningRequirements.authorizedClientTemplate.hasPrefix(
        "anchor apple generic and identifier \"io.github.vtmocanu.zeo-vpn-bar\""
    ))
    #expect(PeerCodeSigningRequirements.authorizedHelperTemplate.hasPrefix(
        "anchor apple generic and identifier \"io.github.vtmocanu.zeo-vpn-bar.helper\""
    ))
    #expect(PeerCodeSigningRequirements.authorizedHelperInfoKey == "ZeoVPNAuthorizedHelperRequirement")
    #expect(PeerCodeSigningRequirements.authorizedClientInfoKey == "ZeoVPNAuthorizedClientRequirement")

    let expectedForbiddenEntitlements = [
        "com.apple.security.get-task-allow",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.disable-executable-page-protection",
        "com.apple.security.cs.allow-jit",
    ]
    #expect(PeerCodeSigningRequirements.forbiddenEntitlements == expectedForbiddenEntitlements)

    let fixtureTeamID = "ABCDE12345"
    for template in [
        PeerCodeSigningRequirements.authorizedClientTemplate,
        PeerCodeSigningRequirements.authorizedHelperTemplate,
    ] {
        let expanded = template.replacingOccurrences(
            of: PeerCodeSigningRequirements.developmentTeamBuildSetting,
            with: fixtureTeamID
        )
        let validated = try PeerCodeSigningRequirements.validateExpandedRequirement(
            expanded,
            template: template
        )
        #expect(validated.value == expanded)
        for entitlement in expectedForbiddenEntitlements {
            #expect(expanded.contains("! entitlement[\"\(entitlement)\"] exists"))
        }

        let weakened = expanded.replacingOccurrences(
            of: " and ! entitlement[\"com.apple.security.get-task-allow\"] exists",
            with: ""
        )
        #expect(throws: PeerCodeSigningRequirementError.unexpectedRequirement) {
            try PeerCodeSigningRequirements.validateExpandedRequirement(
                weakened,
                template: template
            )
        }
    }

    let invalidTeam = PeerCodeSigningRequirements.authorizedClientTemplate.replacingOccurrences(
        of: PeerCodeSigningRequirements.developmentTeamBuildSetting,
        with: "abcde12345"
    )
    #expect(throws: PeerCodeSigningRequirementError.invalidTeamID) {
        try PeerCodeSigningRequirements.validateExpandedRequirement(
            invalidTeam,
            template: PeerCodeSigningRequirements.authorizedClientTemplate
        )
    }
}

private func expandedClientRequirement(appIdentifier: String) -> String {
    PeerCodeSigningRequirements.authorizedClientTemplate
        .replacingOccurrences(of: PeerCodeSigningRequirements.developmentTeamBuildSetting, with: "ABCDE12345")
        .replacingOccurrences(
            of: "\"\(PeerCodeSigningRequirements.appIdentifier)\"",
            with: "\"\(appIdentifier)\""
        )
}

@Test(arguments: [
    "io.github.vtmocanu.zeo-vpn-bar", "com.example.my-zeo", "Com.Example.Zeo2",
    "a." + String(repeating: "b", count: 153),
])
func clientRequirementAcceptsExactlyOneAppIdentifier(identifier: String) throws {
    let value = expandedClientRequirement(appIdentifier: identifier)
    #expect(value.contains("identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"ABCDE12345\""))
    #expect(try PeerCodeSigningRequirements.validateExpandedClientRequirement(value).value == value)
}

@Test(arguments: [
    "", "single", ".com.example", "com.example.", "com..example", "-com.example", "com-.example", "com.-example",
    "com.example-", "com.example.a b", "com.example.*", "com.example_zeo", "com.exämple.zeo", "com.example\nzeo",
    "$(ZEO_APP_BUNDLE_IDENTIFIER)", "a." + String(repeating: "b", count: 154),
    "io.github.vtmocanu.zeo-vpn-bar.helper", "io.github.vtmocanu.zeo-vpn-bar.openconnect-runner",
    "io.github.vtmocanu.zeo-vpn-bar.cli", "io.github.vtmocanu.zeo-vpn-bar.other",
    "IO.github.vtmocanu.zeo-vpn-bar", "IO.GITHUB.vtmocanu.zeo-vpn-bar.helper",
])
func clientRequirementRefusesAppIdentifier(identifier: String) {
    #expect(throws: PeerCodeSigningRequirementError.invalidAppIdentifier) {
        try PeerCodeSigningRequirements.validateExpandedClientRequirement(
            expandedClientRequirement(appIdentifier: identifier)
        )
    }
}

@Test
func clientRequirementRefusesAddedOrWeakenedClauses() {
    let valid = expandedClientRequirement(appIdentifier: "com.example.my-zeo")
    let changed = [
        expandedClientRequirement(appIdentifier: "com.example.my-zeo\" or identifier \"com.example.other"),
        valid + " or identifier \"com.example.other\"",
        "identifier \"com.example.other\" or " + valid,
        valid.replacingOccurrences(of: "anchor apple generic and ", with: ""),
        valid.replacingOccurrences(of: " and ! entitlement[\"com.apple.security.get-task-allow\"] exists", with: ""),
        valid + " ",
    ]
    for value in changed {
        #expect(throws: PeerCodeSigningRequirementError.unexpectedRequirement) {
            try PeerCodeSigningRequirements.validateExpandedClientRequirement(value)
        }
    }
    #expect(throws: PeerCodeSigningRequirementError.invalidTeamID) {
        try PeerCodeSigningRequirements.validateExpandedClientRequirement(
            valid.replacingOccurrences(of: "ABCDE12345", with: "abcde12345")
        )
    }
}

@Test(arguments: ["io.github.vtmocanu.zeo-vpn-bar", "com.example.my-zeo"])
func helperRequirementForTheTeamOfAnApp(identifier: String) throws {
    let client = try PeerCodeSigningRequirements.validateExpandedClientRequirement(expandedClientRequirement(appIdentifier: identifier))
    let helper = try PeerCodeSigningRequirements.authorizedHelper(forTeamOf: client).value
    #expect(helper == PeerCodeSigningRequirements.authorizedHelperTemplate
        .replacingOccurrences(of: PeerCodeSigningRequirements.developmentTeamBuildSetting, with: "ABCDE12345"))
}

@Test
func helperRequirementKeepsItsFixedIdentifier() {
    #expect(throws: PeerCodeSigningRequirementError.unexpectedRequirement) {
        try PeerCodeSigningRequirements.validateExpandedRequirement(
            expandedClientRequirement(appIdentifier: "com.example.my-zeo"),
            template: PeerCodeSigningRequirements.authorizedHelperTemplate
        )
    }
}

@Test
func bundleRequirementLoaderUsesValidatedInfoValues() throws {
    let fixtureTeamID = "ABCDE12345"
    let bundleURL = TestFolders.run
        .appendingPathComponent(UUID().uuidString)
        .appendingPathExtension("bundle")
    let contentsURL = bundleURL.appendingPathComponent("Contents")
    try FileManager.default.createDirectory(
        at: contentsURL,
        withIntermediateDirectories: true
    )
    defer { try? FileManager.default.removeItem(at: bundleURL) }

    let helperRequirement = PeerCodeSigningRequirements.authorizedHelperTemplate
        .replacingOccurrences(
            of: PeerCodeSigningRequirements.developmentTeamBuildSetting,
            with: fixtureTeamID
        )
    let clientRequirement = PeerCodeSigningRequirements.authorizedClientTemplate
        .replacingOccurrences(
            of: PeerCodeSigningRequirements.developmentTeamBuildSetting,
            with: fixtureTeamID
        )
    let info: [String: Any] = [
        "CFBundleIdentifier": "com.example.requirement-fixture",
        "CFBundlePackageType": "BNDL",
        "CFBundleVersion": "1",
        PeerCodeSigningRequirements.authorizedHelperInfoKey: helperRequirement,
        PeerCodeSigningRequirements.authorizedClientInfoKey: clientRequirement,
    ]
    let data = try PropertyListSerialization.data(
        fromPropertyList: info,
        format: .xml,
        options: 0
    )
    try data.write(to: contentsURL.appendingPathComponent("Info.plist"))

    let bundle = try #require(Bundle(url: bundleURL))
    #expect(try PeerCodeSigningRequirements.authorizedHelper(in: bundle).value == helperRequirement)
    #expect(try PeerCodeSigningRequirements.authorizedClient(in: bundle).value == clientRequirement)
}
