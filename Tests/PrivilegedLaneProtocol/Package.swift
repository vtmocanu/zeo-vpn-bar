// swift-tools-version: 6.3
import PackageDescription

// Test framing, pure network-spike fixtures and evidence interpretations. No root-package dependency,
// privileged launch, network mutation or crypto.
let package = Package(
    name: "PrivilegedLaneProtocol",
    platforms: [.macOS(.v14)],
    products: [.library(name: "PrivilegedLaneProtocol", targets: ["PrivilegedLaneProtocol"])],
    targets: [.target(name: "PrivilegedLaneProtocol", path: "Sources")]
)
