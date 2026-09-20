import Foundation
import PrivilegedIPC

/// The helper side of bilateral peer trust.
///
/// The listener must accept only the correctly signed app. The accepted-client
/// requirement is loaded from the helper's embedded Info.plist and validated with
/// `SecRequirementCreateWithString` (inside `PeerCodeSigningRequirements`) before
/// it is ever handed to the Objective-C listener setter. The returned
/// `ValidatedPeerCodeSigningRequirement` is the only type the live setter
/// accepts, so "validate before activation" holds by construction and cannot be
/// bypassed by a caller.
public enum HelperPeerTrust {
    public static func authorizedClientRequirement(
        in bundle: Bundle = .main
    ) throws -> ValidatedPeerCodeSigningRequirement {
        try PeerCodeSigningRequirements.authorizedClient(in: bundle)
    }
}
