import Foundation
import Testing
@testable import ZeoVPNHelperCore

@Suite("The helper's own file is replaced")
struct ReplacedExecutableTests {
    /// Real files in a directory of their own.
    private final class Place {
        let directory: URL
        /// Keeps the old file open, as the running program does.
        private var running: FileHandle?
        var path: String { directory.appendingPathComponent("helper").path }

        init() throws {
            directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-replaced-\(UUID().uuidString.lowercased())")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            try write("old", to: "helper")
            running = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
        }
        deinit {
            try? running?.close()
            try? FileManager.default.removeItem(at: directory)
        }

        func write(_ text: String, to name: String) throws {
            try Data(text.utf8).write(to: directory.appendingPathComponent(name))
        }
        func append(_ text: String) throws {
            let handle = try FileHandle(forWritingTo: URL(fileURLWithPath: path))
            defer { try? handle.close() }
            try handle.seekToEnd()
            try handle.write(contentsOf: Data(text.utf8))
        }
        func move(_ from: String, to: String) throws {
            try #require(rename(directory.appendingPathComponent(from).path, directory.appendingPathComponent(to).path) == 0)
        }
        func remove(_ name: String) throws {
            try FileManager.default.removeItem(at: directory.appendingPathComponent(name))
        }
    }

    private let start = ContinuousClock.now
    private func at(_ seconds: Int) -> ContinuousClock.Instant { start.advanced(by: .seconds(seconds)) }

    private func watched(_ place: Place) throws -> ReplacedExecutable {
        try #require(ReplacedExecutable(path: place.path, settleTime: .seconds(5)))
    }

    private func replacement(_ look: ReplacedExecutable.Look) -> ReplacedExecutable.Replacement? {
        if case .replaced(let replacement) = look { return replacement }
        return nil
    }

    @Test("its own file stays the original, however long it is watched")
    func untouched() throws {
        let place = try Place()
        var watch = try watched(place)
        #expect(watch.look(now: at(0)) == .original)
        #expect(watch.look(now: at(600)) == .original)
        // Bytes changed inside the same file are not a replacement.
        try place.append("more")
        #expect(watch.look(now: at(601)) == .original)
        #expect(watch.look(now: at(900)) == .original)
    }

    @Test("a file moved over it counts once it has stayed the same for the whole time")
    func movedOver() throws {
        let place = try Place()
        var watch = try watched(place)
        try place.write("new", to: "next")
        try place.move("next", to: "helper")
        #expect(watch.look(now: at(0)) == .settling)
        #expect(watch.look(now: at(4)) == .settling)
        let new = try #require(replacement(watch.look(now: at(5))))
        #expect(new.file == ExecutableFileState.read(place.path))
        #expect(watch.isStillReplaced(by: new))
        // Still the same wait at a later look.
        #expect(watch.look(now: at(9)) == .replaced(new))
        #expect(watch.isStillReplaced(by: new))
    }

    @Test("an empty path is not a replacement, and the wait starts with the new file")
    func emptyInBetween() throws {
        let place = try Place()
        var watch = try watched(place)
        try place.remove("helper")
        #expect(watch.look(now: at(0)) == .missing)
        #expect(watch.look(now: at(60)) == .missing)
        try place.write("new", to: "helper")
        #expect(watch.look(now: at(61)) == .settling)
        #expect(watch.look(now: at(65)) == .settling)
        #expect(replacement(watch.look(now: at(66)))?.file == ExecutableFileState.read(place.path))
    }

    @Test("a file that vanishes and comes back waits again")
    func vanishedMeanwhile() throws {
        let place = try Place()
        var watch = try watched(place)
        try place.move("helper", to: "old")
        try place.write("new", to: "helper")
        #expect(watch.look(now: at(0)) == .settling)
        try place.move("helper", to: "aside")
        #expect(watch.look(now: at(3)) == .missing)
        try place.move("aside", to: "helper")
        #expect(watch.look(now: at(6)) == .settling)
        #expect(watch.look(now: at(10)) == .settling)
        #expect(replacement(watch.look(now: at(11))) != nil)
    }

    /// The bundle's signature check runs between the decision and the end.
    @Test("a file that had settled, went away and came back has to settle again", arguments: [true, false])
    func settledThenAway(seen: Bool) throws {
        let place = try Place()
        var watch = try watched(place)
        try place.move("helper", to: "old")
        try place.write("new", to: "helper")
        _ = watch.look(now: at(0))
        let first = try #require(replacement(watch.look(now: at(5))))
        try place.move("helper", to: "aside")
        if seen { #expect(watch.look(now: at(6)) == .missing) }
        try place.move("aside", to: "helper")
        #expect(!watch.isStillReplaced(by: first))
        #expect(watch.look(now: at(7)) == .settling)
        #expect(!watch.isStillReplaced(by: first))
        let second = try #require(replacement(watch.look(now: at(12))))
        #expect(!watch.isStillReplaced(by: first))
        #expect(watch.isStillReplaced(by: second))
    }

    @Test("a slow copy starts the wait again with every change")
    func slowCopy() throws {
        let place = try Place()
        var watch = try watched(place)
        try place.move("helper", to: "old")
        try place.write("n", to: "helper")
        for second in stride(from: 0, through: 12, by: 4) {
            #expect(watch.look(now: at(second)) == .settling)
            try place.append("n")
        }
        #expect(watch.look(now: at(16)) == .settling)
        #expect(watch.look(now: at(20)) == .settling)
        #expect(replacement(watch.look(now: at(21))) != nil)
    }

    @Test("the original put back ends it")
    func putBack() throws {
        let place = try Place()
        var watch = try watched(place)
        try place.move("helper", to: "old")
        try place.write("new", to: "helper")
        _ = watch.look(now: at(0))
        let new = try #require(replacement(watch.look(now: at(5))))
        try place.move("old", to: "helper")
        #expect(!watch.isStillReplaced(by: new))
        #expect(watch.look(now: at(6)) == .original)
    }

    @Test("the last read notices a change after the decision")
    func changedAfterwards() throws {
        let place = try Place()
        var watch = try watched(place)
        try place.move("helper", to: "old")
        try place.write("new", to: "helper")
        _ = watch.look(now: at(0))
        let new = try #require(replacement(watch.look(now: at(5))))
        try place.append("more")
        #expect(!watch.isStillReplaced(by: new))
        try place.remove("helper")
        #expect(!watch.isStillReplaced(by: new))
        // The original itself never passes as its own replacement.
        try place.move("old", to: "helper")
        #expect(!watch.isStillReplaced(by: new))
        #expect(watch.look(now: at(60)) == .original)
    }

    @Test("a folder or a link at the path is no file, and without a first look there is no watch")
    func otherKinds() throws {
        let place = try Place()
        var watch = try watched(place)
        try place.move("helper", to: "old")
        try FileManager.default.createDirectory(atPath: place.path, withIntermediateDirectories: false)
        #expect(watch.look(now: at(0)) == .missing)
        #expect(ReplacedExecutable(path: place.path, settleTime: .seconds(5)) == nil)
        try place.remove("helper")
        #expect(ReplacedExecutable(path: place.path, settleTime: .seconds(5)) == nil)
        try FileManager.default.createSymbolicLink(atPath: place.path, withDestinationPath: "old")
        #expect(watch.look(now: at(10)) == .missing)
    }
}
