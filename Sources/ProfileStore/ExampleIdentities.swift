import VPNCore

extension ProfileStore {
    /// For example data: takes any small file as a certificate with these
    /// details, whatever the passphrase, and reads nothing from it.
    public init(paths: ProfileStorePaths, exampleCertificate details: ClientIdentityDetails?) {
        self.init(paths: paths, migrators: [], writer: AtomicFileWriter(), identityValidator: ExampleIdentityValidator(details: details))
    }
}

private struct ExampleIdentityValidator: ClientIdentityValidating {
    let details: ClientIdentityDetails?
    var isAvailable: Bool { true }
    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? { details }
}
