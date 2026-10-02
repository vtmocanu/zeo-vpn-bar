// swift-tools-version: 6.3

import PackageDescription

let root = "\(Context.packageDirectory)/../../.."

let package = Package(
    name: "FakeGateway",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "OpenConnectRunnerTestSupport", targets: ["OpenConnectRunnerTestSupport"]),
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
    ]
)
