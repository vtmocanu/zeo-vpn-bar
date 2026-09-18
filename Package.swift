// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "ZeoVPNBar",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .executable(name: "ZeoVPNBar", targets: ["ZeoVPNBar"]),
        .library(name: "VPNCore", targets: ["VPNCore"]),
    ],
    targets: [
        .executableTarget(
            name: "ZeoVPNBar",
            dependencies: ["VPNCore"]
        ),
        .target(name: "VPNCore"),
        .testTarget(
            name: "VPNCoreTests",
            dependencies: ["VPNCore"]
        ),
    ]
)
