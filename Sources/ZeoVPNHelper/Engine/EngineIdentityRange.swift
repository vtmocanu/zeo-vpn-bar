import ZeoVPNHelperLaunch

/// The reserved engine UID and GID range, taken from the launch shim so the
/// shim's own refusal and the helper's allocation use one definition.
enum EngineIdentityRange {
    static let first = Int(ZEOVPN_ENGINE_ID_FIRST)
    static let last = Int(ZEOVPN_ENGINE_ID_LAST)
    static let all = first...last
}
