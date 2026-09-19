import VPNCore

/// An in-memory catalog of validated profiles that preserves insertion order and
/// enforces the store-level invariants absent from the domain initializer:
/// a maximum profile count and unique identity across the catalog.
struct ProfileCatalog: Equatable {
    private(set) var profiles: [VPNProfile] = []
    private var identities: Set<String> = []

    /// Appends a profile, rejecting a duplicate identity or an overflow.
    mutating func insertUnique(_ profile: VPNProfile) throws {
        guard profiles.count < VPNProfileContract.maximumProfiles else {
            throw ProfileStoreError.profileLimitExceeded
        }
        guard !identities.contains(profile.id.rawValue) else {
            throw ProfileStoreError.duplicateProfileID
        }
        profiles.append(profile)
        identities.insert(profile.id.rawValue)
    }

    /// Replaces an existing profile in place, or appends a new one.
    mutating func upsert(_ profile: VPNProfile) throws {
        if let index = profiles.firstIndex(where: { $0.id == profile.id }) {
            profiles[index] = profile
        } else {
            try insertUnique(profile)
        }
    }

    mutating func remove(_ id: ProfileID) {
        guard let index = profiles.firstIndex(where: { $0.id == id }) else { return }
        profiles.remove(at: index)
        identities.remove(id.rawValue)
    }

    func contains(_ id: ProfileID) -> Bool {
        identities.contains(id.rawValue)
    }
}
