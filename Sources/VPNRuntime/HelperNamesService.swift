import HelperClient
import PrivilegedIPC
import VPNCore

/// What the helper keeps about a profile's approved names. It needs no lease,
/// so it also works while the VPN is off and after the profile is deleted.
public protocol HelperNamesService: Sendable {
    func namesApproval(of profileID: ProfileID) async -> EngineCallOutcome<DNSApprovalResult>
    func withdrawNames(of profileID: ProfileID) async -> EngineCallOutcome<DNSWithdrawResult>
}

extension PrivilegedHelperClient: HelperNamesService {
    public func namesApproval(of profileID: ProfileID) async -> EngineCallOutcome<DNSApprovalResult> {
        await negotiated { try await $0.dnsApproval(DNSApprovalRequest(profileID: profileID)) }
    }

    public func withdrawNames(of profileID: ProfileID) async -> EngineCallOutcome<DNSWithdrawResult> {
        await negotiated { try await $0.withdrawDNS(DNSWithdrawRequest(profileID: profileID)) }
    }

    /// A helper that restarted knows no session: negotiate once, ask once more.
    /// Both requests can be repeated without harm.
    private func negotiated<Result: Sendable>(
        _ call: @Sendable (PrivilegedHelperClient) async throws -> Result
    ) async -> EngineCallOutcome<Result> {
        var isSecond = false
        while true {
            do { return .success(try await call(self)) } catch {
                let failure = Self.engineFailure(error)
                guard failure == .protocolError(.notNegotiated), !isSecond, (try? await negotiate()) != nil else { return .failed(failure) }
                isSecond = true
            }
        }
    }
}
