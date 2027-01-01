import Darwin

/// The macOS that runs, by the name macOS gives its build, such as "27A100".
public enum MacOSBuild {
    /// nil when the system does not say.
    public static var running: String? {
        var length = 0
        guard sysctlbyname("kern.osversion", nil, &length, nil, 0) == 0, length > 1 else { return nil }
        var text = [UInt8](repeating: 0, count: length)
        guard sysctlbyname("kern.osversion", &text, &length, nil, 0) == 0 else { return nil }
        return String(decoding: text.prefix { $0 != 0 }, as: UTF8.self)
    }
}
