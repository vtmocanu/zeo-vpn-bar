import CredentialStore
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D11.1: stored names reach the screen only through the sanitizer.
/// VPNCore already refuses control and format characters (Foundation's
/// `controlCharacters` is Cc plus Cf) and, since D11.2, U+2028/U+2029, so the
/// sanitizer is defence in depth: these tests pin both layers.
@Suite("Acceptance: render boundary", .timeLimit(.minutes(1)))
@MainActor
struct RenderBoundaryAcceptanceTests {
    @Test("the editor refuses a name holding a direction override, zero-width, or separator character, as a name error")
    func editorRefusesInvisibleCharacters() async throws {
        let rig = AccRig.make()
        await rig.model.start()
        for scalar in ["\u{202E}", "\u{200B}", "\u{2066}", "\u{2028}", "\u{85}"] {
            let editor = ProfileEditor(model: rig.model, mode: .create)
            editor.draft = ProfileDraft(displayName: "Profile \(scalar)A", endpoints: [.init(host: "vpn.example.com", port: "443")])
            #expect(await editor.save() == false)
            #expect(editor.fieldErrors == [.displayName: .invalidDisplayName])
        }
        #expect(rig.model.profiles.isEmpty)
    }

    @Test("the sanitizer replaces every line, paragraph, control, and format scalar and nothing else")
    func sanitizerTable() {
        let replaced: [Unicode.Scalar] = ["\u{0}", "\u{7}", "\u{A}", "\u{D}", "\u{85}", "\u{200B}", "\u{200E}", "\u{202E}", "\u{2028}", "\u{2029}", "\u{2066}", "\u{FEFF}"]
        for scalar in replaced {
            #expect(DisplayText.sanitize("a\(Character(scalar))b") == "a\u{FFFD}b", "U+\(String(scalar.value, radix: 16))")
        }
        for kept in ["Profile A", "Profil\u{E9} \u{1F511}", "e\u{301}", "\u{5D0}\u{5D1}", "a b"] {
            #expect(DisplayText.sanitize(kept) == kept)
        }
    }
}
