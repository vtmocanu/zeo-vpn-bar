// swift-tools-version: 6.3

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
        .library(name: "EngineRunnerProtocol", targets: ["EngineRunnerProtocol"]),
        .library(name: "RunnerTrust", targets: ["RunnerTrust"]),
        .library(name: "OpenConnectRunnerCore", targets: ["OpenConnectRunnerCore"]),
        .library(name: "ProfileStore", targets: ["ProfileStore"]),
        .library(name: "CredentialStore", targets: ["CredentialStore"]),
        .library(name: "HelperClient", targets: ["HelperClient"]),
        .library(name: "ZeoVPNHelperCore", targets: ["ZeoVPNHelperCore"]),
        .library(name: "VPNRuntime", targets: ["VPNRuntime"]),
        .library(name: "OpenConnectEngine", targets: ["OpenConnectEngine"]),
        .library(name: "ZeoVPNBarUI", targets: ["ZeoVPNBarUI"]),
    ],
    dependencies: [
        .package(path: "Tests/OpenConnectRunnerTests/FakeGateway"),
    ],
    targets: [
        .target(
            name: "PrivilegedLaneProtocol",
            dependencies: ["VPNCore", "PrivilegedIPC", "PrivilegedIPCCodec"],
            path: "Tests/PrivilegedLaneProtocol"
        ),
        .target(name: "PrivilegedLaneSupport", path: "Tests/PrivilegedLaneSupport"),
        .executableTarget(
            name: "ZeoVPNPrivilegedLane",
            dependencies: [
                "ZeoVPNHelperCore", "ZeoVPNHelperLaunch", "PrivilegedIPC", "PrivilegedIPCCodec",
                "EngineRunnerProtocol", "RunnerTrust", "HelperClient", "VPNRuntime", "OpenConnectEngine",
                "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "PrivilegedLaneSupport",
                "PrivilegedLaneProtocol",
            ],
            path: "Tests/PrivilegedLane"
        ),
        .executableTarget(
            name: "ZeoVPNPrivilegedGatewayFixture",
            dependencies: [
                "OpenConnectRunnerCore",
                "COpenConnect", "VPNCore", "EngineRunnerProtocol", "RunnerTrust", "OpenConnectEngine",
                "VPNRuntime", "HelperClient", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport",
                "PrivilegedLaneSupport", "PrivilegedLaneProtocol",
                .product(name: "OpenConnectRunnerTestSupport", package: "FakeGateway"),
            ],
            path: "Tests/PrivilegedGatewayFixtures"
        ),
        .executableTarget(
            name: "ZeoVPNAccessibilityLane",
            dependencies: ["ZeoVPNBarUI", "VPNCore", "VPNRuntime", "ProfileStore", "CredentialStore"],
            path: "Tests/AccessibilityLane"
        ),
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
            name: "EngineRunnerProtocol",
            dependencies: ["VPNCore", "PrivilegedIPC", "PrivilegedIPCCodec"]
        ),
        // The only target that carries the ad hoc runner define (PRD #3 D2).
        .target(
            name: "RunnerTrust",
            swiftSettings: [
                .define("ZEOVPN_ADHOC_RUNNER", .when(configuration: .debug)),
            ]
        ),
        .target(name: "ZeoVPNHelperLaunch"),
        // The OpenConnect stack is built by Scripts/build-openconnect.sh (task
        // deps:openconnect) and reached through the gitignored symlink below.
        // Only targets that link (tests, executables) need it; `swift build`
        // of the libraries does not.
        .target(
            name: "COpenConnect",
            linkerSettings: [
                .unsafeFlags(["-L\(Context.packageDirectory)/.deps/openconnect/active/lib"]),
                .linkedLibrary("openconnect"),
                .linkedLibrary("gnutls"),
                .linkedLibrary("hogweed"),
                .linkedLibrary("nettle"),
                .linkedLibrary("gmp"),
                .linkedLibrary("tasn1"),
                .linkedLibrary("xml2"),
                .linkedLibrary("z"),
                .linkedLibrary("iconv"),
                .linkedFramework("Security"),
                .linkedFramework("CoreFoundation"),
            ]
        ),
        .target(
            name: "OpenConnectRunnerCore",
            dependencies: ["VPNCore", "EngineRunnerProtocol", "COpenConnect"],
            path: "Sources/OpenConnectRunner"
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
            dependencies: [
                "VPNCore", "PrivilegedIPC", "PrivilegedIPCCodec", "EngineRunnerProtocol", "RunnerTrust",
                "ZeoVPNHelperLaunch",
            ],
            path: "Sources/ZeoVPNHelper"
        ),
        .target(
            name: "VPNRuntime",
            dependencies: ["VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "HelperClient"]
        ),
        .target(
            name: "OpenConnectEngine",
            dependencies: [
                "VPNCore", "PrivilegedIPC", "HelperClient", "ProfileStore", "VPNRuntime", "EngineRunnerProtocol",
                "RunnerTrust",
            ]
        ),
        .target(
            name: "ZeoVPNBarUI",
            dependencies: [
                "VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "HelperClient", "VPNRuntime",
                "OpenConnectEngine",
            ],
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
            dependencies: ["PrivilegedIPCCodec", "PrivilegedIPC", "VPNCore"]
        ),
        .testTarget(
            name: "EngineRunnerProtocolTests",
            dependencies: ["EngineRunnerProtocol", "PrivilegedIPCCodec", "PrivilegedIPC", "VPNCore"]
        ),
        .testTarget(
            name: "RunnerTrustTests",
            dependencies: ["RunnerTrust"]
        ),
        .testTarget(
            name: "OpenConnectRunnerTests",
            dependencies: [
                "OpenConnectRunnerCore", "EngineRunnerProtocol", "VPNCore",
                "COpenConnect",
                .product(name: "OpenConnectRunnerTestSupport", package: "FakeGateway"),
            ],
            exclude: ["FakeGateway"]
        ),
        .testTarget(
            name: "ProfileStoreTests",
            dependencies: ["ProfileStore", "VPNCore"]
        ),
        .testTarget(
            name: "CredentialStoreTests",
            dependencies: ["CredentialStore", "CredentialStoreTestSupport"]
        ),
        .testTarget(
            name: "HelperClientTests",
            dependencies: ["HelperClient", "PrivilegedIPC", "PrivilegedIPCCodec", "VPNCore"]
        ),
        .testTarget(
            name: "ZeoVPNHelperCoreTests",
            dependencies: [
                "ZeoVPNHelperCore", "EngineRunnerProtocol", "RunnerTrust", "PrivilegedIPC", "PrivilegedIPCCodec",
                "VPNCore",
            ]
        ),
        .testTarget(
            name: "VPNRuntimeTests",
            dependencies: ["VPNRuntime", "VPNCore", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "HelperClient", "PrivilegedIPC"]
        ),
        .testTarget(
            name: "OpenConnectEngineTests",
            dependencies: [
                "OpenConnectEngine", "VPNRuntime", "EngineRunnerProtocol", "RunnerTrust", "HelperClient",
                "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "PrivilegedIPC", "VPNCore",
                .product(name: "OpenConnectRunnerTestSupport", package: "FakeGateway"),
            ],
            exclude: ["Fixtures/Driver"]
        ),
        .testTarget(
            name: "ZeoVPNBarUITests",
            dependencies: ["ZeoVPNBarUI", "VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "HelperClient", "VPNRuntime"]
        ),
        .testTarget(
            name: "IntegrationTests",
            dependencies: [
                "HelperClient", "ZeoVPNHelperCore", "VPNRuntime", "ProfileStore", "CredentialStore",
                "CredentialStoreTestSupport", "PrivilegedIPC", "PrivilegedIPCCodec", "VPNCore", "EngineRunnerProtocol",
                "RunnerTrust", "OpenConnectEngine",
                "ZeoVPNBarUI", "PrivilegedLaneSupport",
                .product(name: "OpenConnectRunnerTestSupport", package: "FakeGateway"),
            ]
        ),
    ]
)
