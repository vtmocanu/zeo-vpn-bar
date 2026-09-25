// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "ZeoVPNBar",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(name: "VPNCore", targets: ["VPNCore"]),
        .library(name: "PrivilegedIPC", targets: ["PrivilegedIPC"]),
        .library(name: "PrivilegedIPCCodec", targets: ["PrivilegedIPCCodec"]),
        .library(name: "ProfileStore", targets: ["ProfileStore"]),
        .library(name: "CredentialStore", targets: ["CredentialStore"]),
        .library(name: "HelperClient", targets: ["HelperClient"]),
        .library(name: "ZeoVPNHelperCore", targets: ["ZeoVPNHelperCore"]),
        .library(name: "VPNRuntime", targets: ["VPNRuntime"]),
        .library(name: "ZeoVPNBarUI", targets: ["ZeoVPNBarUI"]),
    ],
    targets: [
        .target(name: "VPNCore"),
        .target(
            name: "PrivilegedIPC",
            dependencies: ["VPNCore"]
        ),
        .target(
            name: "PrivilegedIPCCodec",
            dependencies: ["VPNCore", "PrivilegedIPC"]
        ),
        .target(
            name: "ProfileStore",
            dependencies: ["VPNCore"]
        ),
        .target(
            name: "CredentialStore",
            dependencies: ["VPNCore"]
        ),
        .target(
            name: "CredentialStoreTestSupport",
            dependencies: ["VPNCore", "CredentialStore"]
        ),
        .target(
            name: "HelperClient",
            dependencies: ["VPNCore", "PrivilegedIPC", "PrivilegedIPCCodec"]
        ),
        .target(
            name: "ZeoVPNHelperCore",
            dependencies: ["VPNCore", "PrivilegedIPC", "PrivilegedIPCCodec"],
            path: "Sources/ZeoVPNHelper"
        ),
        .target(
            name: "VPNRuntime",
            dependencies: ["VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "HelperClient"]
        ),
        .target(
            name: "ZeoVPNBarUI",
            dependencies: ["VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "HelperClient", "VPNRuntime"],
            path: "Sources/ZeoVPNBar"
        ),
        .testTarget(
            name: "VPNCoreTests",
            dependencies: ["VPNCore"]
        ),
        .testTarget(
            name: "PrivilegedIPCTests",
            dependencies: ["PrivilegedIPC"]
        ),
        .testTarget(
            name: "PrivilegedIPCCodecTests",
            dependencies: ["PrivilegedIPCCodec"]
        ),
        .testTarget(
            name: "ProfileStoreTests",
            dependencies: ["ProfileStore"]
        ),
        .testTarget(
            name: "CredentialStoreTests",
            dependencies: ["CredentialStore", "CredentialStoreTestSupport"]
        ),
        .testTarget(
            name: "HelperClientTests",
            dependencies: ["HelperClient"]
        ),
        .testTarget(
            name: "ZeoVPNHelperCoreTests",
            dependencies: ["ZeoVPNHelperCore"]
        ),
        .testTarget(
            name: "VPNRuntimeTests",
            dependencies: ["VPNRuntime", "VPNCore", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "HelperClient", "PrivilegedIPC"]
        ),
        .testTarget(
            name: "ZeoVPNBarUITests",
            dependencies: ["ZeoVPNBarUI", "VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "HelperClient", "VPNRuntime"]
        ),
        .testTarget(
            name: "IntegrationTests",
            dependencies: ["HelperClient", "ZeoVPNHelperCore", "VPNRuntime", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "PrivilegedIPC", "PrivilegedIPCCodec", "VPNCore"]
        ),
    ]
)
