import VPNCore

/// The line under a profile's name: engine, protocol and servers.
enum ProfileSummary {
    static func text(_ profile: VPNProfile) -> String {
        var parts = [UIText.backend(profile.backend)]
        if case .openConnect(let settings)? = profile.backendExtension {
            switch (settings.engineProtocol, settings.gpEntry) {
            case (.anyConnect, _): parts.append("AnyConnect compatible")
            case (.globalProtect, .portal?): parts.append("GlobalProtect portal")
            case (.globalProtect, .gateway?): parts.append("GlobalProtect gateway")
            case (.globalProtect, nil): parts.append("GlobalProtect")
            }
        }
        if let first = profile.endpoints.first {
            let backups = profile.endpoints.count - 1
            let server = "\(first.host):\(first.port)"
            parts.append(backups == 0 ? server : server + " and \(backups) backup" + (backups == 1 ? "" : "s"))
        }
        return parts.joined(separator: " · ")
    }
}
