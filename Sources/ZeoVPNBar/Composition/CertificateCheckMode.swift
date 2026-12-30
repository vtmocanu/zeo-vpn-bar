import ProfileStore

/// The app's executable, started again to check one certificate file: a file
/// that crashes the Security framework then ends that process, not the app
/// and its VPNs.
public enum CertificateCheckMode {
    /// First statement of the app's `main`: a check run must start no part of
    /// the app. Returns at once in a normal start.
    public static func runIfRequested() {
        ClientIdentityCheckProcess.runIfRequested()
    }
}
