import VPNCore

/// An in-memory catalog of validated profiles that preserves insertion order and
/// enforces the store-level invariants absent from the domain initializer:
/// a maximum profile count, unique identity across the catalog, and at most one
/// profile referencing any imported client identity.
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
        try requireUnreferencedIdentity(of: profile)
        profiles.append(profile)
        identities.insert(profile.id.rawValue)
    }

    /// Replaces an existing profile in place, or appends a new one.
    mutating func upsert(_ profile: VPNProfile) throws {
        if let index = profiles.firstIndex(where: { $0.id == profile.id }) {
            try requireUnreferencedIdentity(of: profile)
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

    /// The profile referencing `identity`, if any.
    func profile(referencing identity: ClientIdentityID) -> VPNProfile? {
        profiles.first { $0.clientIdentityID == identity }
    }

    /// Throws `identityInUse` when a profile other than `profile` references
    /// the client identity `profile` references.
    private func requireUnreferencedIdentity(of profile: VPNProfile) throws {
        guard let identity = profile.clientIdentityID,
              let holder = self.profile(referencing: identity),
              holder.id != profile.id
        else {
            return
        }
        throw ClientIdentityError.identityInUse
    }
}

extension VPNProfile {
    /// The imported client identity this profile references, if any.
    var clientIdentityID: ClientIdentityID? {
        switch backendExtension {
        case .openConnect(let settings)?: settings.clientIdentityID
        case nil: nil
        }
    }
}
