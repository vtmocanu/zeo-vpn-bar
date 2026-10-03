// swift-tools-version: 6.3
import PackageDescription

let package = Package(
    name: "OpenConnectEngineTestDriver",
    platforms: [.macOS(.v14)],
    products: [.executable(name: "OpenConnectEngineTestDriver", targets: ["OpenConnectEngineTestDriver"])],
    dependencies: [.package(name: "ZeoVPNBar", path: "../../../..")],
    targets: [.executableTarget(
        name: "OpenConnectEngineTestDriver",
        dependencies: [
            .product(name: "OpenConnectRunnerCore", package: "ZeoVPNBar"),
            .product(name: "EngineRunnerProtocol", package: "ZeoVPNBar"),
            .product(name: "VPNCore", package: "ZeoVPNBar")
        ],
        path: "Sources"
    )]
)
