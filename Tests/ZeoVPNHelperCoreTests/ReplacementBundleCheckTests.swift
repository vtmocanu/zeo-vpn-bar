import Foundation
import PrivilegedIPC
import Testing
@testable import ZeoVPNHelperCore

@Suite("The new app is there completely")
struct ReplacementBundleCheckTests {
    private static let helperName = PeerCodeSigningRequirements.helperIdentifier
    private static let appRequirement = "identifier \"com.example.zeo-test\""
    private static let helperRequirement = "identifier \"\(helperName)\""

    /// A small app, signed without a certificate. Nothing in it is run.
    private final class App {
        let folder: URL
        var bundle: URL { folder.appendingPathComponent("Test.app") }
        var helper: URL { bundle.appendingPathComponent("Contents/Resources/" + ReplacementBundleCheckTests.helperName) }
        var page: URL { bundle.appendingPathComponent("Contents/Resources/page.txt") }

        init() throws {
            folder = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-bundle-\(UUID().uuidString.lowercased())")
            for name in ["MacOS", "Resources"] {
                try FileManager.default.createDirectory(at: bundle.appendingPathComponent("Contents/" + name), withIntermediateDirectories: true)
            }
            let info = ["CFBundleIdentifier": "com.example.zeo-test", "CFBundleExecutable": "Test", "CFBundlePackageType": "APPL"]
            try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
                .write(to: bundle.appendingPathComponent("Contents/Info.plist"))
            let main = bundle.appendingPathComponent("Contents/MacOS/Test")
            for program in [main, helper] {
                try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: program)
            }
            try Data("page".utf8).write(to: page)
            try sign(helper, ReplacementBundleCheckTests.helperName)
            try sign(bundle, "com.example.zeo-test")
        }
        deinit { try? FileManager.default.removeItem(at: folder) }

        func sign(_ url: URL, _ identifier: String) throws {
            let task = Process()
            task.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            task.arguments = ["-f", "-s", "-", "-i", identifier, url.path]
            (task.standardOutput, task.standardError) = (FileHandle.nullDevice, FileHandle.nullDevice)
            try task.run()
            task.waitUntilExit()
            try #require(task.terminationStatus == 0)
        }

        func check(app: String = ReplacementBundleCheckTests.appRequirement, helper requirement: String = ReplacementBundleCheckTests.helperRequirement) throws -> Bool {
            try #require(ReplacementBundleCheck(helperPath: helper.path, appRequirement: app, helperRequirement: requirement)).isComplete()
        }
    }

    @Test("a complete app passes, and only with both identifiers")
    func complete() throws {
        let app = try App()
        #expect(try app.check())
        #expect(try !app.check(app: "identifier \"com.example.other\""))
        #expect(try !app.check(helper: "identifier \"com.example.other\""))
        #expect(try !app.check(app: "not a requirement"))
    }

    @Test("a file that is missing, cut short or added fails, and passes again once it is right")
    func incomplete() throws {
        let app = try App()
        let page = try Data(contentsOf: app.page)
        try FileManager.default.removeItem(at: app.page)
        #expect(try !app.check())
        try page.prefix(2).write(to: app.page)
        #expect(try !app.check())
        try page.write(to: app.page)
        #expect(try app.check())
        let added = app.bundle.appendingPathComponent("Contents/Resources/added.txt")
        try Data("x".utf8).write(to: added)
        #expect(try !app.check())
        try FileManager.default.removeItem(at: added)
        #expect(try app.check())
        try FileManager.default.removeItem(at: app.bundle.appendingPathComponent("Contents/_CodeSignature"))
        #expect(try !app.check())
    }

    @Test("a helper that is not the one the app was signed with fails")
    func otherHelper() throws {
        let app = try App()
        try FileManager.default.removeItem(at: app.helper)
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/false"), to: app.helper)
        try app.sign(app.helper, Self.helperName)
        #expect(try !app.check())
    }

    @Test("a helper that is not inside an app has no check", arguments: [
        "/usr/local/bin/\(ReplacementBundleCheckTests.helperName)", "/Applications/Test/Contents/Resources/\(ReplacementBundleCheckTests.helperName)",
        "/Applications/Test.app/Contents/Resources/other", "Test.app/Contents/Resources/\(ReplacementBundleCheckTests.helperName)", "",
    ])
    func otherPlace(path: String) {
        #expect(ReplacementBundleCheck(helperPath: path, appRequirement: Self.appRequirement, helperRequirement: Self.helperRequirement) == nil)
    }
}
