import Foundation
import Security
import Testing
import VPNCore
@testable import PrivilegedIPC

private let canonicalUUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

@Test
func wireContractFreezesEnvelopeAndLimits() {
    #expect(PrivilegedIPCWireContract.wireEnvelopeVersion == 1)
    #expect(PrivilegedIPCWireContract.negotiationProtocolVersion == 0)
    #expect(PrivilegedIPCWireContract.supportedProtocolVersions == [1])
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
        "error",
    ])
    #expect(!PrivilegedIPCOperation.error.isRequestOperation)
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
    ])
}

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
func codeRequirementsFreezeBilateralIdentifiersAndHardeningClauses() {
    #expect(PeerCodeSigningRequirements.appIdentifier == "io.github.vtmocanu.zeo-vpn-bar")
    #expect(PeerCodeSigningRequirements.helperIdentifier == "io.github.vtmocanu.zeo-vpn-bar.helper")
    #expect(PeerCodeSigningRequirements.machServiceName == PeerCodeSigningRequirements.helperIdentifier)

    let fixtureTeamID = "ABCDE12345"
    for template in [
        PeerCodeSigningRequirements.authorizedClient,
        PeerCodeSigningRequirements.authorizedHelper,
    ] {
        let expanded = template.replacingOccurrences(
            of: PeerCodeSigningRequirements.developmentTeamBuildSetting,
            with: fixtureTeamID
        )
        var requirement: SecRequirement?
        let status = SecRequirementCreateWithString(
            expanded as CFString,
            SecCSFlags(rawValue: 0),
            &requirement
        )
        #expect(status == errSecSuccess)
        #expect(requirement != nil)
        for entitlement in PeerCodeSigningRequirements.forbiddenEntitlements {
            #expect(expanded.contains("! entitlement[\"\(entitlement)\"] exists"))
        }
    }
}
