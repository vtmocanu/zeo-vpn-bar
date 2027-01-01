// swift-tools-version: 6.3

import PackageDescription

// The OpenVPN runner (PRD #125), kept in a package of its own until the engine
// is switched on: neither the root package nor the Xcode project builds it, so a
// normal build neither needs the OpenVPN stack nor contains any of it. For a
// test build with the engine, Scripts/build-openvpn-runner.sh builds it first.
// Build the stack first with Scripts/build-openvpn.sh.
let stack = "\(Context.packageDirectory)/../../.deps/openvpn/active"

let package = Package(
    name: "OpenVPNRunner",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "OpenVPNRunnerCore", targets: ["OpenVPNRunnerCore"]),
        .executable(name: "OpenVPNRunner", targets: ["OpenVPNRunner"]),
    ],
    dependencies: [.package(name: "ZeoVPNBar", path: "../..")],
    targets: [
        // The only file that sees the library. It offers a small C interface.
        .target(
            name: "COpenVPN",
            cxxSettings: [.unsafeFlags(["-isystem", "\(stack)/include"])],
            linkerSettings: [
                .unsafeFlags(["-L\(stack)/lib"]),
                .linkedLibrary("openvpn3client"),
                .linkedLibrary("ssl"),
                .linkedLibrary("crypto"),
                .linkedLibrary("lz4"),
                .linkedLibrary("c++"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("IOKit"),
                .linkedFramework("CoreServices"),
                .linkedFramework("SystemConfiguration"),
            ]
        ),
        .target(
            name: "OpenVPNRunnerCore",
            dependencies: [
                "COpenVPN", .product(name: "VPNCore", package: "ZeoVPNBar"),
                .product(name: "EngineRunnerProtocol", package: "ZeoVPNBar"), .product(name: "OpenVPNChannel", package: "ZeoVPNBar"),
            ]
        ),
        .executableTarget(name: "OpenVPNRunner", dependencies: ["OpenVPNRunnerCore"]),
        .testTarget(
            name: "OpenVPNRunnerTests",
            dependencies: [
                "COpenVPN", "OpenVPNRunnerCore", .product(name: "VPNCore", package: "ZeoVPNBar"),
                .product(name: "EngineRunnerProtocol", package: "ZeoVPNBar"), .product(name: "OpenVPNChannel", package: "ZeoVPNBar"),
                .product(name: "PrivilegedIPC", package: "ZeoVPNBar"),
            ]
        ),
    ],
    cxxLanguageStandard: .cxx17
)
