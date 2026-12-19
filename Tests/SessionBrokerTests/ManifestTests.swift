import Foundation
import RunnerTrust
import SessionBrokerCore
import Testing

let sha = String(repeating: "a", count: 40)
let digest = String(repeating: "0", count: 64)

func entryJSON(_ path: String, size: String = "10", sha256: String = digest) -> String {
    #"{"path":"\#(path)","size":\#(size),"sha256":"\#(sha256)"}"#
}

func manifestJSON(
    version: String = "1",
    sha: String = sha,
    phases: String = "all",
    lanes: String = #"["root-cases"]"#,
    files: [String: String]? = nil
) -> String {
    let files = files ?? [
        "ZeoVPNSessionBroker": entryJSON("/build/ZeoVPNSessionBroker"),
        "ZeoVPNPrivilegedLane": entryJSON("/build/ZeoVPNPrivilegedLane"),
        "ZeoVPNPrivilegedGatewayFixture": entryJSON("/build/ZeoVPNPrivilegedGatewayFixture"),
        RunnerCodeIdentity.runnerIdentifier: entryJSON("/build/runner"),
    ]
    let fileText = files.sorted { $0.key < $1.key }.map { #""\#($0.key)":\#($0.value)"# }.joined(separator: ",")
    return #"{"version":\#(version),"sha":"\#(sha)","phases":"\#(phases)","lanes":\#(lanes),"files":{\#(fileText)}}"#
}

func parse(_ text: String) throws -> SessionManifest { try SessionManifest.parse(Array(text.utf8)) }

func expectFailure(_ expected: SessionManifest.Failure, _ text: String, sourceLocation: SourceLocation = #_sourceLocation) {
    #expect(throws: expected, sourceLocation: sourceLocation) { try parse(text) }
}

@Suite struct ManifestTests {
    @Test func runnerFileNameMatchesTheRunnerIdentity() {
        #expect(SessionFile.runner.rawValue == RunnerCodeIdentity.runnerIdentifier)
    }

    @Test func parsesAValidManifest() throws {
        let manifest = try parse(manifestJSON())
        #expect(manifest.sha == sha)
        #expect(manifest.phases == .all)
        #expect(manifest.lanes.map(\.id) == ["root-cases"])
        #expect(Set(manifest.files.keys) == Set(SessionFile.allCases))
        #expect(manifest.files[.lane] == ManifestEntry(path: "/build/ZeoVPNPrivilegedLane", size: 10, sha256: digest))
        #expect(try parse(manifestJSON(phases: "root,helper")).phases == .rootHelper)
    }

    @Test func refusesOversizeInput() {
        let padded = manifestJSON() + String(repeating: " ", count: SessionManifest.maximumBytes)
        expectFailure(.oversize, padded)
    }

    @Test func refusesMalformedTopLevel() {
        expectFailure(.malformed("json"), "{")
        expectFailure(.malformed("json"), manifestJSON() + "x")
        expectFailure(.malformed("top level"), "[]")
        expectFailure(.malformed("keys"), #"{"version":1}"#)
        let extraKey = manifestJSON().dropLast() + #","extra":1}"#
        expectFailure(.malformed("keys"), String(extraKey))
        // Duplicate keys are a tamper vector, never last-wins.
        let duplicate = #"{"version":1,"#.appending(manifestJSON().dropFirst())
        expectFailure(.malformed("json"), duplicate)
    }

    @Test func refusesBadScalars() {
        expectFailure(.unsupportedVersion, manifestJSON(version: "2"))
        expectFailure(.malformed("version"), manifestJSON(version: "1.0"))
        expectFailure(.malformed("version"), manifestJSON(version: #""1""#))
        expectFailure(.malformed("sha"), manifestJSON(sha: String(repeating: "A", count: 40)))
        expectFailure(.malformed("sha"), manifestJSON(sha: String(repeating: "a", count: 39)))
        expectFailure(.malformed("phases"), manifestJSON(phases: "root"))
        expectFailure(.malformed("phases"), manifestJSON(phases: "helper,root"))
    }

    @Test func lanesComeOnlyFromTheCompiledInAllowlist() {
        expectFailure(.malformed("lanes"), manifestJSON(lanes: "[]"))
        expectFailure(.malformed("lanes"), manifestJSON(lanes: "[1]"))
        expectFailure(.laneNotAllowed("--root-cases"), manifestJSON(lanes: #"["--root-cases"]"#))
        expectFailure(.laneNotAllowed("route-slice"), manifestJSON(lanes: #"["route-slice"]"#))
        expectFailure(.laneNotAllowed("network-spike"), manifestJSON(lanes: #"["root-cases","network-spike"]"#))
        // Listing an allowed lane twice is not a way to run it twice.
        expectFailure(.laneOrder, manifestJSON(lanes: #"["root-cases","root-cases"]"#))
    }

    @Test func requiresExactlyTheFilesTheLanesNeed() {
        var files = [
            "ZeoVPNSessionBroker": entryJSON("/b/broker"),
            "ZeoVPNPrivilegedLane": entryJSON("/b/lane"),
            "ZeoVPNPrivilegedGatewayFixture": entryJSON("/b/fixture"),
        ]
        expectFailure(.missingFile(RunnerCodeIdentity.runnerIdentifier), manifestJSON(files: files))
        files[RunnerCodeIdentity.runnerIdentifier] = entryJSON("/b/runner")
        files["extra-tool"] = entryJSON("/b/extra")
        expectFailure(.unexpectedFile("extra-tool"), manifestJSON(files: files))
    }

    @Test func refusesBadEntries() {
        func with(_ entry: String) -> String {
            manifestJSON(files: [
                "ZeoVPNSessionBroker": entryJSON("/b/broker"),
                "ZeoVPNPrivilegedLane": entry,
                "ZeoVPNPrivilegedGatewayFixture": entryJSON("/b/fixture"),
                RunnerCodeIdentity.runnerIdentifier: entryJSON("/b/runner"),
            ])
        }
        let bad = SessionManifest.Failure.badEntry("ZeoVPNPrivilegedLane")
        for path in ["relative/lane", "/", "/b/../lane", "/b/./lane", "/b//lane", "/b/lane/", "/b/la\\u0001ne",
                     "/" + String(repeating: "x", count: SessionManifest.maximumPathBytes)] {
            expectFailure(bad, with(entryJSON(path)))
        }
        for size in ["0", "-1", "1.5", "1e3", #""10""#, String(SessionManifest.maximumFileSize + 1)] {
            expectFailure(bad, with(entryJSON("/b/lane", size: size)))
        }
        for hash in [String(repeating: "A", count: 64), String(repeating: "0", count: 63), String(repeating: "g", count: 64)] {
            expectFailure(bad, with(entryJSON("/b/lane", sha256: hash)))
        }
        expectFailure(bad, with(#"{"path":"/b/lane","size":10}"#))
        expectFailure(bad, with(#"{"path":"/b/lane","size":10,"sha256":"\#(digest)","mode":1}"#))
        expectFailure(bad, with(#""/b/lane""#))
    }

    func withQuiescence(_ value: String) -> String { String(manifestJSON().dropLast()) + #","quiescence":"# + value + "}" }

    @Test func quiescenceIsOptionalAndEmptyWhenAbsent() throws {
        #expect(try parse(manifestJSON()).quiescence == ManifestQuiescence())
        let manifest = try parse(withQuiescence(
            #"{"filters":[{"bundle":"com.example.filter.data","team":"ABCDE12345"}],"agents":["example-agent","Example Agent"]}"#
        ))
        #expect(manifest.quiescence.filters == [FilterIdentity(bundle: "com.example.filter.data", team: "ABCDE12345")])
        #expect(manifest.quiescence.agents == ["example-agent", "Example Agent"])
        #expect(try parse(withQuiescence(#"{"filters":[],"agents":[]}"#)).quiescence == ManifestQuiescence())
    }

    @Test func refusesBadQuiescenceData() {
        let filter = { (bundle: String, team: String) in #"{"filters":[{"bundle":"\#(bundle)","team":"\#(team)"}],"agents":[]}"# }
        let agents = { (list: String) in #"{"filters":[],"agents":\#(list)}"# }
        let cases: [(String, String)] = [
            ("shape", #"{"filters":[]}"#),
            ("shape", #"{"filters":[],"agents":[],"extra":1}"#),
            ("shape", #"[]"#),
            ("filter", #"{"filters":[{"bundle":"a.b"}],"agents":[]}"#),
            ("filter", #"{"filters":[{"bundle":"a.b","team":"ABCDE12345","x":1}],"agents":[]}"#),
            ("filter bundle", filter("", "ABCDE12345")),
            ("filter bundle", filter("a..b", "ABCDE12345")),
            ("filter bundle", filter(".a", "ABCDE12345")),
            ("filter bundle", filter("a/b", "ABCDE12345")),
            ("filter bundle", filter(String(repeating: "a", count: 256), "ABCDE12345")),
            ("filter team", filter("a.b", "abcde12345")),
            ("filter team", filter("a.b", "ABCDE1234")),
            ("filter team", filter("a.b", "ABCDE123456")),
            ("duplicate filter", #"{"filters":[{"bundle":"a.b","team":"ABCDE12345"},{"bundle":"a.b","team":"ABCDE12345"}],"agents":[]}"#),
            ("agent", agents(#"[""]"#)),
            ("agent", agents(#"["bin/agent"]"#)),
            ("agent", agents(#"[".."]"#)),
            ("agent", agents(#"["a\u0001b"]"#)),
            ("agent", agents(#"[1]"#)),
            ("agent", agents(#"["\#(String(repeating: "a", count: 256))"]"#)),
            ("duplicate agent", agents(#"["a","a"]"#)),
            ("too many agents", agents("[" + (0..<65).map { #""a\#($0)""# }.joined(separator: ",") + "]")),
            ("too many filters", #"{"filters":["# + (0..<17).map { #"{"bundle":"a.b\#($0)","team":"ABCDE12345"}"# }
                .joined(separator: ",") + #"],"agents":[]}"#),
        ]
        for (reason, value) in cases {
            expectFailure(.badQuiescence(reason), withQuiescence(value))
        }
    }

    @Test func requiredFilesAreTheBrokerPlusEachLanesFiles() {
        #expect(SessionManifest.requiredFiles(for: []) == [.broker])
        #expect(SessionManifest.requiredFiles(for: [LaneAllowlist.rootCases]) == Set(SessionFile.allCases))
    }
}
