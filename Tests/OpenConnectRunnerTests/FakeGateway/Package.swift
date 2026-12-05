// swift-tools-version: 6.3

import PackageDescription

let root = "\(Context.packageDirectory)/../../.."

let package = Package(
    name: "FakeGateway",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "OpenConnectRunnerTestSupport", targets: ["OpenConnectRunnerTestSupport"]),
        .library(name: "LiveFixtureGateway", targets: ["LiveFixtureGateway"]),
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
            dependencies: ["OpenConnectRunnerTestSupport"],
            path: "LiveGateway"
        ),
    ]
)
