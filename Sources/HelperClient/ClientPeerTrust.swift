import Foundation
import PrivilegedIPC

/// The app side of bilateral peer trust.
///
/// The client connection must accept only the correctly signed helper. The
/// accepted-helper requirement is loaded from the app's Info.plist and validated
/// with `SecRequirementCreateWithString` (inside `PeerCodeSigningRequirements`)
/// before it is handed to the Objective-C connection setter. The live transport
/// accepts only the resulting `ValidatedPeerCodeSigningRequirement`, so
/// "validate before activation" is guaranteed by the type rather than by call
/// ordering.
public enum ClientPeerTrust {
    public static func authorizedHelperRequirement(
        in bundle: Bundle = .main
    ) throws -> ValidatedPeerCodeSigningRequirement {
        try PeerCodeSigningRequirements.authorizedHelper(in: bundle)
    }
}
