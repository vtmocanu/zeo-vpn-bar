import Foundation
import PrivilegedIPC
import Security

/// Whether the app around a new helper file is there completely.
///
/// An update can still be copying the app when the helper's file is already in
/// place. The app's signature covers all its files, so it holds only once they
/// are all there. Like ``ReplacedExecutable`` this only times a restart: macOS
/// and the peers' own requirements decide whom to trust.
struct ReplacementBundleCheck: Sendable {
    private let app: URL
    private let helper: URL
    private let appRequirement: String
    private let helperRequirement: String

    /// `client` is what the running helper demands of its app. Nil when the
    /// helper's path is not the one it has inside an app.
    init?(helperPath: String, client: ValidatedPeerCodeSigningRequirement) {
        guard let helper = try? PeerCodeSigningRequirements.authorizedHelper(forTeamOf: client) else { return nil }
        self.init(helperPath: helperPath, appRequirement: client.value, helperRequirement: helper.value)
    }

    /// With explicit requirements, so that tests need no certificate of a team.
    init?(helperPath: String, appRequirement: String, helperRequirement: String) {
        let inside = "/Contents/Resources/" + PeerCodeSigningRequirements.helperIdentifier
        guard helperPath.hasPrefix("/"), helperPath.hasSuffix(".app" + inside) else { return nil }
        app = URL(fileURLWithPath: String(helperPath.dropLast(inside.count)), isDirectory: true)
        helper = URL(fileURLWithPath: helperPath, isDirectory: false)
        self.appRequirement = appRequirement
        self.helperRequirement = helperRequirement
    }

    /// Reads every file of the app, so it takes a while. Not to be called with a
    /// lock that a request can wait for. It uses no network.
    func isComplete() -> Bool {
        Self.isValid(helper, helperRequirement) && Self.isValid(app, appRequirement)
    }

    private static func isValid(_ url: URL, _ text: String) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement else { return false }
        // Made anew each time: a code object remembers what it has read.
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return false }
        let flags = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode).union(.noNetworkAccess)
        return SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess
    }
}
