/// A slot that asks for a client certificate. It runs in a role of its own
/// (`--serve-live-certificate`), never together with the other slots.
extension LiveSlotConfiguration {
    /// Slot E: one certificate, then username and password.
    public static let slotE = LiveSlotConfiguration(
        name: "E", port: 18447, username: "fixture-user", password: "fixture-password",
        address: "203.0.113.49", netmask: "255.255.255.240", splitInclude: "203.0.113.48/255.255.255.240",
        serverKeyFile: "slot-e-server.key", caKeyFile: "slot-e-ca.key", clientCertificateFile: "slot-e-client.pem"
    )
}
