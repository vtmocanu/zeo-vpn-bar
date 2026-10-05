#if DEBUG
enum RootLanePaths {
    static let directory = "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9"
    static let ancestors = ["/", "/Library", "/Library/Application Support"]
    static let lock = directory + "/lane.lock"
    static let runTemplate = directory + "/run.XXXXXX"
    static let binPrefix = directory + "/bin."
}
#endif
