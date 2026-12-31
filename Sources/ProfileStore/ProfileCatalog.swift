import VPNCore

/// An in-memory catalog of validated profiles that preserves insertion order and
/// enforces the store-level invariants absent from the domain initializer:
/// a maximum profile count, unique identity across the catalog, and at most one
/// profile referencing any imported client identity. Profiles of a newer version
/// keep their place among the others and count for all three.
struct ProfileCatalog: Equatable {
    enum Entry: Equatable {
        case known(VPNProfile)
        case newer(NewerProfile)

        var id: ProfileID {
            switch self {
            case .known(let profile): profile.id
            case .newer(let profile): profile.id
            }
        }

        fileprivate func holds(_ identity: ClientIdentityID) -> Bool {
            switch self {
            case .known(let profile): profile.clientIdentityID == identity
            case .newer(let profile): profile.mentions(identity)
            }
        }
    }

    private(set) var entries: [Entry] = []
    private var identities: Set<String> = []

    /// The profiles that this version can use.
    var profiles: [VPNProfile] {
        entries.compactMap { if case .known(let profile) = $0 { profile } else { nil } }
    }

    /// The profiles that only a newer version can use.
    var newer: [NewerProfile] {
        entries.compactMap { if case .newer(let profile) = $0 { profile } else { nil } }
    }

    /// Of all profiles, also those of a newer version. Whatever cleans up after
    /// deleted profiles asks here, not ``profiles``.
    var ids: Set<ProfileID> { Set(entries.map(\.id)) }

    /// Appends a profile, rejecting a duplicate identity or an overflow.
    mutating func insertUnique(_ profile: VPNProfile) throws {
        try insertUnique(.known(profile))
    }

    mutating func insertUnique(_ entry: Entry) throws {
        guard entries.count < VPNProfileContract.maximumProfiles else {
            throw ProfileStoreError.profileLimitExceeded
        }
        guard !identities.contains(entry.id.rawValue) else {
            throw ProfileStoreError.duplicateProfileID
        }
        try requireUnreferencedIdentity(of: entry)
        entries.append(entry)
        identities.insert(entry.id.rawValue)
    }

    /// Replaces an existing profile in place, or appends a new one. One of a
    /// newer version is never replaced.
    mutating func upsert(_ profile: VPNProfile) throws {
        guard let index = entries.firstIndex(where: { $0.id == profile.id }) else { return try insertUnique(profile) }
        try requireKnown(profile.id)
        try requireUnreferencedIdentity(of: .known(profile))
        entries[index] = .known(profile)
    }

    mutating func remove(_ id: ProfileID) {
        entries.removeAll { $0.id == id }
        identities.remove(id.rawValue)
    }

    func contains(_ id: ProfileID) -> Bool {
        identities.contains(id.rawValue)
    }

    /// Throws `madeWithNewerVersion` for the ID of such a profile.
    func requireKnown(_ id: ProfileID) throws {
        guard !newer.contains(where: { $0.id == id }) else { throw ProfileStoreError.madeWithNewerVersion }
    }

    /// The profiles that reference `identity`, or may: see
    /// ``NewerProfile/mentions(_:)``.
    func holders(of identity: ClientIdentityID) -> [ProfileID] {
        entries.filter { $0.holds(identity) }.map(\.id)
    }

    /// Throws `identityInUse` when `entry` and another one hold the same client
    /// identity. Two of a newer version are not compared: which of their texts
    /// is a certificate is not known.
    private func requireUnreferencedIdentity(of entry: Entry) throws {
        let isTaken = switch entry {
        case .known(let profile):
            profile.clientIdentityID.map { holders(of: $0).contains { $0 != profile.id } } ?? false
        case .newer(let newer):
            profiles.contains { $0.clientIdentityID.map(newer.mentions) ?? false }
        }
        if isTaken { throw ClientIdentityError.identityInUse }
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
