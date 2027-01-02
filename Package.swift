// swift-tools-version: 6.3

import PackageDescription

let package = Package(
    name: "ZeoVPNBar",
    platforms: [
        .macOS(.v15),
    ],
    products: [
        .library(name: "VPNCore", targets: ["VPNCore"]),
        .library(name: "PrivilegedIPC", targets: ["PrivilegedIPC"]),
        .library(name: "PrivilegedIPCCodec", targets: ["PrivilegedIPCCodec"]),
        .library(name: "EngineRunnerProtocol", targets: ["EngineRunnerProtocol"]),
        .library(name: "RunnerTrust", targets: ["RunnerTrust"]),
        .library(name: "OpenConnectRunnerCore", targets: ["OpenConnectRunnerCore"]),
        .library(name: "ProfileStore", targets: ["ProfileStore"]),
        .library(name: "OpenVPNImport", targets: ["OpenVPNImport"]),
        .library(name: "OpenVPNChannel", targets: ["OpenVPNChannel"]),
        .library(name: "CredentialStore", targets: ["CredentialStore"]),
        .library(name: "HelperClient", targets: ["HelperClient"]),
        .library(name: "ZeoVPNHelperCore", targets: ["ZeoVPNHelperCore"]),
        .library(name: "VPNRuntime", targets: ["VPNRuntime"]),
        .library(name: "OpenConnectEngine", targets: ["OpenConnectEngine"]),
        .library(name: "OpenVPNEngine", targets: ["OpenVPNEngine"]),
        .library(name: "ZeoVPNBarUI", targets: ["ZeoVPNBarUI"]),
        .library(name: "AppControl", targets: ["AppControl"]),
        .library(name: "ZeoVPNCLICore", targets: ["ZeoVPNCLICore"]),
    ],
    dependencies: [
        .package(path: "Tests/OpenConnectRunnerTests/FakeGateway"),
        .package(path: "Tests/PrivilegedLaneProtocol"),
    ],
    targets: [
        .target(name: "PrivilegedLaneSupport", path: "Tests/PrivilegedLaneSupport", linkerSettings: [.linkedLibrary("pcap"), .linkedLibrary("resolv")]),
        // PRD #20's session broker: manifest, allowlist, itinerary and input
        // framing. Pure logic, so it is tested without root.
        .target(name: "SessionBrokerCore", dependencies: ["StrictJSON"], path: "Tests/SessionBrokerCore"),
        // The broker's file-system and process side, with the root paths and
        // owner injected so it is tested as the desktop user.
        // The broker's one credential-dropping launcher: the scoped-DNS
        // fixture as the desktop user (PRD #4 M3 D2c-3).
        .target(name: "SessionBrokerSupport", path: "Tests/SessionBrokerSupport"),
        // The fixture DNS activation file's locked writer, withdrawer and
        // sweeper, shared by the broker and the privileged lane (M3 D3c).
        .target(name: "FixtureDNSActivationStore", dependencies: ["FixtureDNSRecord"],
                path: "Tests/FixtureDNSActivationStore"),
        .target(name: "SessionBrokerRuntime",
                dependencies: ["SessionBrokerCore", "SessionBrokerSupport", "FixtureDNSRecord", "FixtureDNSActivationStore"],
                path: "Tests/SessionBrokerRuntime"),
        // The DNS pilot's administrative command (PRD #4): run by the user
        // through sudo, never shipped in the app.
        .target(name: "DNSPilotAdminCore", dependencies: ["FixtureDNSRecord", "VPNCore"], path: "Tests/DNSPilotAdminCore"),
        .executableTarget(name: "dns-pilot-admin", dependencies: ["DNSPilotAdminCore"], path: "Tests/DNSPilotAdmin"),
        // One table of activation-file layouts that the helper's reader and
        // the broker's reader must refuse alike (PRD #4 M3 D2c-3).
        .target(name: "FixtureRecordFileCases", path: "Tests/FixtureRecordFileCases"),
        // The broker executable: started once with sudo, it stages itself and
        // re-executes the staged copy (see prds/20).
        .executableTarget(name: "ZeoVPNSessionBroker", dependencies: ["SessionBrokerRuntime"], path: "Tests/SessionBroker"),
        .executableTarget(
            name: "ZeoVPNPrivilegedLane",
            dependencies: [
                "ZeoVPNHelperCore", "ZeoVPNHelperLaunch", "PrivilegedIPC", "PrivilegedIPCCodec",
                "EngineRunnerProtocol", "RunnerTrust", "HelperClient", "VPNRuntime", "OpenConnectEngine",
                "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "PrivilegedLaneSupport",
                "FixtureDNSRecord", "FixtureDNSActivationStore", "DNSPilotAdminCore",
                // Measurement 18's interception check: the session broker's own.
                "SessionBrokerCore", "SessionBrokerRuntime",
                // PRD #53's root case runs the product's own checks.
                "LocalChecks",
                .product(name: "PrivilegedLaneProtocol", package: "PrivilegedLaneProtocol"),
            ],
            path: "Tests/PrivilegedLane",
            linkerSettings: [.linkedFramework("SystemConfiguration")]
        ),
        .executableTarget(
            name: "ZeoVPNAccessibilityLane",
            dependencies: [
                "ZeoVPNBarUI", "VPNCore", "VPNRuntime", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport",
                "PrivilegedIPC", "AppControl", "OpenConnectEngine",
            ],
            path: "Tests/AccessibilityLane"
        ),
        // The app's side of the OpenVPN root case (PRD #125). Never in a product;
        // Scripts/build-openvpn-lane.sh puts it into a copy of a signed app.
        .executableTarget(
            name: "ZeoVPNOpenVPNLane",
            dependencies: [
                "ZeoVPNBarUI", "VPNCore", "VPNRuntime", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport",
                "HelperClient", "OpenVPNImport", "PrivilegedIPC", "RunnerTrust",
            ],
            path: "Tests/OpenVPNLane"
        ),
        // The app's certificate check run, for ProfileStoreTests.
        .executableTarget(name: "certificate-check-fixture", dependencies: ["ProfileStore"], path: "Tests/CertificateCheckFixture"),
        .target(name: "VPNCore"),
        // Runs the user's own checks of this Mac (PRD #48). It depends on the
        // domain types only, so it cannot reach the helper or a credential.
        .target(name: "LocalChecks", dependencies: ["VPNCore"]),
        // A strict, bounded JSON scanner that rejects duplicate keys: the
        // profile store and the control channel's create request. Foundation only.
        .target(name: "StrictJSON"),
        // Reads an OpenVPN file into typed settings (PRD #125). It opens no
        // path. Nothing in the app uses it while the engine is switched off.
        .target(name: "OpenVPNImport", dependencies: ["VPNCore"]),
        // The stored form of an import's settings, for the profile store and
        // for the channel below.
        .target(name: "OpenVPNRecordCoding", dependencies: ["VPNCore", "StrictJSON"]),
        // What the app and the OpenVPN runner say to each other directly, past
        // the helper: a greeting and one start with the keys.
        .target(name: "OpenVPNChannel", dependencies: ["VPNCore", "PrivilegedIPC", "OpenVPNRecordCoding"]),
        .testTarget(name: "OpenVPNChannelTests", dependencies: ["OpenVPNChannel", "OpenVPNRecordCoding", "PrivilegedIPC", "VPNCore"]),
        // The fixture DNS activation record (PRD #4 M3): pure decoding, shared
        // by the helper that reads it and the session broker that writes it.
        .target(name: "FixtureDNSRecord", dependencies: ["VPNCore", "StrictJSON"]),
        // The app control channel (PRD #8): frames, socket, server and
        // client. Foundation only, so the command-line tool stays small.
        .target(name: "AppControl", dependencies: ["StrictJSON"]),
        // The command-line tool's parsing, rendering and exit statuses; no
        // business logic. The Xcode tool target links it into the bundle.
        .target(
            name: "ZeoVPNCLICore",
            dependencies: ["AppControl"],
            path: "Sources/ZeoVPNCLI"
        ),
        // The tool itself, for package-level end-to-end tests; the shipped
        // copy is built by the Xcode project.
        .executableTarget(
            name: "zeovpn",
            dependencies: ["AppControl", "ZeoVPNCLICore"],
            path: "App/ZeoVPNCLI"
        ),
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
        // Every build of this target needs its headers, so `swift build` does
        // too; targets that link also need the libraries.
        .target(
            name: "COpenConnect",
            cSettings: [
                .unsafeFlags(["-I\(Context.packageDirectory)/.deps/openconnect/active/include"]),
            ],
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
            dependencies: ["VPNCore", "StrictJSON", "OpenVPNRecordCoding"]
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
                "VPNCore", "PrivilegedIPC", "PrivilegedIPCCodec", "EngineRunnerProtocol", "RunnerTrust", "StrictJSON",
                "ZeoVPNHelperLaunch", "FixtureDNSRecord",
            ],
            path: "Sources/ZeoVPNHelper",
            // Read-only use: the system resolvers in State:/Network/Global/DNS.
            linkerSettings: [.linkedFramework("SystemConfiguration")]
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
            name: "OpenVPNEngine",
            dependencies: ["VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "VPNRuntime", "OpenVPNChannel"]
        ),
        .testTarget(
            name: "OpenVPNEngineTests",
            dependencies: [
                "TestFolders", "OpenVPNEngine", "OpenVPNChannel", "VPNRuntime", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport",
                "PrivilegedIPC", "VPNCore",
            ]
        ),
        .target(
            name: "ZeoVPNBarUI",
            dependencies: [
                "VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "HelperClient", "VPNRuntime",
                "OpenConnectEngine", "OpenVPNEngine", "OpenVPNChannel", "AppControl", "LocalChecks", "OpenVPNImport",
            ],
            path: "Sources/ZeoVPNBar",
            // Read-only use: which DNS settings this Mac has (DNSInventory).
            linkerSettings: [.linkedFramework("SystemConfiguration")]
        ),
        // One folder for each test process, and nothing left of it afterwards.
        .target(name: "TestFolders", path: "Tests/TestFolders"),
        .testTarget(name: "TestFoldersTests", dependencies: ["TestFolders"]),
        .testTarget(
            name: "AppControlTests",
            dependencies: ["AppControl", "ZeoVPNCLICore"]
        ),
        .testTarget(
            name: "VPNCoreTests",
            dependencies: ["VPNCore"]
        ),
        .testTarget(name: "OpenVPNImportTests", dependencies: ["TestFolders", "OpenVPNImport", "VPNCore"]),
        .testTarget(name: "LocalChecksTests", dependencies: ["TestFolders", "LocalChecks", "VPNCore"]),
        .testTarget(
            name: "PrivilegedIPCTests",
            dependencies: ["TestFolders", "PrivilegedIPC"]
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
            dependencies: ["TestFolders", "RunnerTrust"]
        ),
        .testTarget(
            name: "OpenConnectRunnerTests",
            dependencies: [
                "TestFolders",
                "OpenConnectRunnerCore", "EngineRunnerProtocol", "VPNCore",
                "COpenConnect",
                .product(name: "OpenConnectRunnerTestSupport", package: "FakeGateway"),
            ],
            exclude: ["FakeGateway"]
        ),
        .testTarget(
            name: "LiveFixtureGatewayTests",
            dependencies: [
                "TestFolders", "LocalChecks",
                "OpenConnectRunnerCore", "EngineRunnerProtocol", "VPNCore", "COpenConnect",
                .product(name: "OpenConnectRunnerTestSupport", package: "FakeGateway"),
                .product(name: "LiveFixtureGateway", package: "FakeGateway"),
            ]
        ),
        .testTarget(
            name: "ProfileStoreTests",
            dependencies: ["TestFolders", "ProfileStore", "VPNCore", "StrictJSON", "certificate-check-fixture"]
        ),
        .testTarget(
            name: "CredentialStoreTests",
            dependencies: ["CredentialStore", "CredentialStoreTestSupport"]
        ),
        .testTarget(
            name: "HelperClientTests",
            dependencies: ["TestFolders", "HelperClient", "PrivilegedIPC", "PrivilegedIPCCodec", "VPNCore"]
        ),
        .testTarget(
            name: "ZeoVPNHelperCoreTests",
            dependencies: [
                "TestFolders",
                "ZeoVPNHelperCore", "EngineRunnerProtocol", "RunnerTrust", "PrivilegedIPC", "PrivilegedIPCCodec",
                "VPNCore", "FixtureDNSRecord", "FixtureRecordFileCases",
                // The app's reading of the helper's route report, held against the helper's own plan.
                "VPNRuntime",
            ]
        ),
        .testTarget(
            name: "VPNRuntimeTests",
            dependencies: ["TestFolders", "VPNRuntime", "VPNCore", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "HelperClient", "PrivilegedIPC"]
        ),
        .testTarget(
            name: "OpenConnectEngineTests",
            dependencies: [
                "TestFolders",
                "OpenConnectEngine", "VPNRuntime", "EngineRunnerProtocol", "RunnerTrust", "HelperClient",
                "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "PrivilegedIPC", "VPNCore",
                // The fake gateway calls into this module and the stack it links.
                // FakeGateway cannot depend on this package, so its users do.
                "COpenConnect",
                .product(name: "OpenConnectRunnerTestSupport", package: "FakeGateway"),
            ],
            exclude: ["Fixtures/Driver"]
        ),
        .testTarget(
            name: "ZeoVPNBarUITests",
            dependencies: ["TestFolders", "OpenVPNChannel", "ZeoVPNBarUI", "VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "CredentialStoreTestSupport", "HelperClient", "VPNRuntime", "OpenConnectEngine", "AppControl", "LocalChecks", "OpenVPNImport"]
        ),
        .testTarget(
            name: "SessionBrokerTests",
            dependencies: ["TestFolders", "SessionBrokerCore", "SessionBrokerRuntime", "RunnerTrust", "PrivilegedIPC", "FixtureDNSRecord",
                           "FixtureRecordFileCases", "FixtureDNSActivationStore"]
        ),
        .testTarget(name: "DNSPilotAdminTests", dependencies: ["TestFolders", "DNSPilotAdminCore", "FixtureDNSRecord", "VPNCore"]),
        .testTarget(
            name: "IntegrationTests",
            dependencies: [
                "TestFolders",
                "HelperClient", "ZeoVPNHelperCore", "VPNRuntime", "ProfileStore", "CredentialStore",
                "CredentialStoreTestSupport", "PrivilegedIPC", "PrivilegedIPCCodec", "VPNCore", "EngineRunnerProtocol",
                "RunnerTrust", "OpenConnectEngine",
                "ZeoVPNBarUI", "PrivilegedLaneSupport",
                // For the fake gateway, as in OpenConnectEngineTests.
                "COpenConnect",
                .product(name: "PrivilegedLaneProtocol", package: "PrivilegedLaneProtocol"),
                .product(name: "OpenConnectRunnerTestSupport", package: "FakeGateway"),
            ]
        ),
    ]
)
