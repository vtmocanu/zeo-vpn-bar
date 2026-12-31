// swift-tools-version: 6.3

import PackageDescription

let root = "\(Context.packageDirectory)/../../.."

let package = Package(
    name: "FakeGateway",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "OpenConnectRunnerTestSupport", targets: ["OpenConnectRunnerTestSupport"]),
        .library(name: "LiveFixtureGateway", targets: ["LiveFixtureGateway"]),
    ],
    dependencies: [
        .package(path: "../../PrivilegedLaneProtocol"),
    ],
    targets: [
        .target(
            name: "OpenConnectRunnerTestSupport",
            path: "CSupport",
            cSettings: [
                .unsafeFlags([
                    "-I\(root)/.deps/openconnect/active/include",
                    "-I\(root)/Sources/COpenConnect/include",
                ]),
            ]
        ),
        // The persistent local fixture gateway: strict request and frame
        // parsing, the state-directory rules and the slot loop.
        .target(
            name: "LiveFixtureGateway",
            dependencies: [
                "OpenConnectRunnerTestSupport",
                // The strict DNS question parser, shared with the network spike.
                .product(name: "PrivilegedLaneProtocol", package: "PrivilegedLaneProtocol"),
            ],
            path: "LiveGateway"
        ),
    ]
)
