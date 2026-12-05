// swift-tools-version: 6.3
import PackageDescription

let package = Package(
    name: "ZeoVPNPrivilegedGatewayFixture",
    platforms: [.macOS(.v14)],
    products: [.executable(name: "ZeoVPNPrivilegedGatewayFixture", targets: ["ZeoVPNPrivilegedGatewayFixture"])],
    dependencies: [
        .package(name: "ZeoVPNBar", path: "../.."),
        .package(path: "../OpenConnectRunnerTests/FakeGateway"),
        .package(path: "../PrivilegedLaneProtocol"),
    ],
    targets: [.executableTarget(
        name: "ZeoVPNPrivilegedGatewayFixture",
        dependencies: [
            .product(name: "PrivilegedLaneProtocol", package: "PrivilegedLaneProtocol"),
            .product(name: "VPNCore", package: "ZeoVPNBar"),
            .product(name: "ProfileStore", package: "ZeoVPNBar"),
            .product(name: "OpenConnectRunnerCore", package: "ZeoVPNBar"),
            .product(name: "OpenConnectRunnerTestSupport", package: "FakeGateway"),
            .product(name: "LiveFixtureGateway", package: "FakeGateway"),
        ],
        path: "Sources/Fixture"
    )]
)
