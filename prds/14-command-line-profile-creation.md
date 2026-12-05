# PRD #14: Create Profiles from the Command Line

- **Issue:** [#14](https://github.com/vtmocanu/zeo-vpn-bar/issues/14)
- **Priority:** Medium
- **Status:** Implementation complete. M1 implemented in 0f9afd2 (PR #15); the live check passed on 2026-12-02 (15 of 15, recorded in #10).
- **Depends on:** PRD #8 (done). Nothing unfinished. The two `zeovpn` signing fixes (embedded identifier, no entitlements) reach main with the PRD #4 merge; this PRD needs them only for its live check, not to build or test.

## Problem

`zeovpn` can read status and logs and connect or disconnect, but it cannot create a profile. A script, a coding agent or a live test that needs a profile must use the window, or quit the app and edit the profile file by hand. The live acceptance run for #10 needed a throwaway profile aimed at an unreachable gateway, and the only way to add it from a terminal was that hand edit: slow, easy to get wrong, and it bypasses the editor's validation.

## Outcome

`zeovpn profile add` asks the running app to create one OpenConnect profile from non-secret settings. It runs the same validation and the same store write as the editor's Save, so it cannot create anything the window cannot. The new profile has complete settings, so it is ready to attempt a connection; credentials and gateway reachability are separate. Secrets never pass through the tool: passwords, certificate passphrases, challenge answers and client certificates are still entered in the app and kept in the Keychain.

Acceptance examples (neutral values; the pin is a syntactically valid dummy):

1. `zeovpn profile add "Profile C" --protocol globalprotect --gp-entry gateway --endpoint 192.0.2.1:443 --username test --pin pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=` prints the new profile's ID and exits 0. The profile appears in the menu and in `zeovpn status`, Disconnected. Its first `zeovpn connect` asks for the password in the app, exactly as a profile made in the window would.
2. A bad value is refused before anything is saved, exit 65, naming the field in the editor's own wording: a truncated pin gives the editor's invalid-pin message, the same pin twice gives "This pin repeats an earlier one.", `--gp-entry` with AnyConnect gives "AnyConnect does not use a GlobalProtect entry.", and a 17th endpoint gives the editor's endpoint-count message. With `--json`, the refusal is one object listing every field error. No rejected value is echoed back.
3. While profile editing is blocked in the app (the store is unavailable or cleanup records need recovery), or the profile limit is reached, `profile add` exits 5 with the app's reason, and nothing changes.

## Out of scope

- Secrets of any kind on the command line or in the request: passwords, certificate passphrases, challenge answers, and client-certificate import (PKCS#12 files). An AnyConnect profile that needs a client certificate is created without one; the certificate is added in the app.
- Editing, renaming and deleting profiles from the command line. Delete is irreversible and needs its own confirmation design; edit needs a field-merge design. Both are later additions if wanted.
- OpenVPN profiles: there is no OpenVPN engine, so the app cannot complete one.
- Creating an incomplete profile (OpenConnect with no settings). The window allows it as a draft; the command creates only profiles with complete settings.
- Idempotent create (create-if-absent by name). Scripts keep the returned ID.
- Importing profile files or other clients' configuration formats.
- Route and DNS policy fields: they belong to PRD #4's profile policy and are added to this command once that ships.

## Modules and seams

- **Control contract (`AppControl`)**: a new closed operation `createProfile` carrying a `ControlProfileSpec`: display name, protocol, GlobalProtect entry, authentication group, username, endpoints (host and port strings) and server pins, all plain strings exactly as typed. There is no secret field and no client-identity field. The answer is a created profile (ID and normalized name, plus whether another profile already uses that name), or a refusal with a closed code and, for validation failures, per-field errors: a field token, an index where relevant, and the editor's message, never the rejected value.
  - **Strict decoding.** The create request is decoded against explicit key allowlists for the envelope, the spec and each endpoint object, with a parser that rejects duplicate keys (the strict scanner `ProfileStore` already uses, moved where both modules can use it). An unknown key at any level, including any password, passphrase or client-identity key, a duplicate key or a wrong type is refused as `malformedRequest` before dispatch, with nothing written. The existing operations keep their current decoding.
  - **Transport ceilings vs domain rules.** Transport ceilings only bound memory and are deliberately looser than the domain rules, so every domain violation still reaches the editor's validator and comes back as a field error: each string field at most 1 KiB as typed, at most 32 endpoints, at most 8 pins. The domain limits (name 1 to 80 characters and 256 bytes after trimming and NFC, username 128 bytes after NFC, host 253 bytes after normalization, 1 to 16 endpoints, 1 to 4 pins) are applied by `ProfileDraftValidator` and the `VPNCore` initializers, after normalization, exactly as in the window. `maximumRequestBytes` rises from 4 KiB to 64 KiB and is still checked before parsing. The frame cap and the field ceilings are independent and both apply: a request can satisfy every field ceiling and still exceed the frame cap (32 endpoints of 1 KiB hosts alone approach it). A maximum valid domain request (16 endpoints, 4 pins, every field at its domain limit) is far below the cap. A value beyond a transport ceiling is refused as `malformedRequest`; the CLI checks the same ceilings, and the encoded frame size against the cap, before sending, and reports either as a usage error, as it already does for selector length.
  - **Same-user trust, new persistent operation.** The channel stays same-user only. Profile creation is the first control operation that changes persistent data, and it is documented as such in `docs/usage.md`. It adds no capability a same-user process lacks (the window and the profile file already allow it), and a created profile holds no credential: connecting it still needs the user to enter the password or certificate in the app.
- **App handler (`AppModel+Control`)**: maps a `ControlProfileSpec` to the editor's `ProfileDraft` and calls the existing `save(_:mode: .create)`. That reuses `ProfileDraftValidator`, the editing block, the store's profile limit and the reload of the menu and window. Display names follow the editor: a duplicate name is allowed, and the answer says so, so the CLI can warn that name selectors for it are now ambiguous and that the ID selects it. Outcome mapping: `.saved` to created; `.invalid` to field errors; the editing block and `profileLimitExceeded` to the policy refusal; any other store or unexpected error to a save-failed refusal that says the profile may or may not have been written (exit 73).
  - **Resource bounds.** One create is in flight per control connection, the existing connection cap applies, and the store serializes writes. No concurrent-create invariant is needed, because duplicate names are allowed.
- **CLI (`zeovpn profile add`)**: parses the flags into a spec, checks the transport ceilings, sends it, and renders the created ID (with the duplicate-name warning on standard error), or the field errors, as text or `--json`. Flags: `--protocol anyconnect|globalprotect` (required), `--gp-entry portal|gateway` (GlobalProtect), `--group` (AnyConnect), `--username`, `--endpoint HOST[:PORT]` (repeatable; port defaults to 443 as in the editor; an IPv6 host is written in brackets, `[2001:db8::1]:443`), `--pin` (repeatable), `--json`. The name is the one operand.
  - **Exit statuses.** 0 created; 64 wrong command line or a value beyond a transport ceiling; 65 a value failed validation; 5 the app would not create a profile now (editing blocked, profile limit); 75 the app was loading, busy, or did not answer in time; 73 the app could not save the profile (it may or may not exist; EX_CANTCREAT); 76 a malformed or incompatible exchange; plus the existing 69, 71 and 77. A save failure after the write may have started, and a timeout, both say to check `zeovpn status` for the name before retrying, since the profile may exist. An older app answers `unknownOperation`, or `requestTooLarge` for a request over its 4 KiB cap; both map to 76 with a message that the app is a different version.

## Testing decisions

- Contract: codec round trips; a maximum valid domain request decodes; each field at its ceiling decodes; a request within every field ceiling but over the 64 KiB frame cap is refused before parsing; each field one byte over its ceiling, 33 endpoints and 9 pins are refused; unknown, duplicate, ill-typed and secret-named keys at the envelope, spec and endpoint levels are refused with nothing dispatched. Follow `ControlCodecTests`.
- Handler: in-process tests against the real `AppModel` with an in-memory store, following `AppControlActionTests`: a created profile matches what Save produces for the same draft; each validation error maps to its field with the editor's message and no echoed value; names that are valid only after trimming or NFC are accepted; a duplicate name is created with the flag set; the editing block and the profile limit refuse without writing; a store failure during the write gives the save-failed refusal.
- CLI: parser tests for every flag and misuse, the transport-ceiling and frame-size usage errors (nothing sent), and golden text and `--json` output for success, duplicate warning, refusal and the save-failed check-before-retry message, following `CLITests` and `CLIActionTests`.
- End to end over the socket: one create, one validation refusal and one blocked create (editing blocked) through the real client and server, following the real-model, real-socket test in `AppControlActionTests`.
- Live: one check added to the next combined session: create the throwaway unreachable profile with `zeovpn profile add`, then run it through `connect` as #10 did.

## Milestones

### M1: `zeovpn profile add` creates an OpenConnect profile ✅

Blocked by: none.

The whole path in one slice: the contract operation with strict decoding and transport ceilings, the app handler over the editor's Save, the CLI command with text and `--json`, `docs/usage.md` (command, flags, exit statuses, the secrets rule, the retry rule, profile creation as a persistent operation), and the tests above. Also corrects the stale `ControlContract` comment that calls the channel read-only.

Acceptance:
- The three acceptance examples pass in tests against the real model and over the socket.
- A create request carrying any key outside the allowlists (for example a password key) is refused as malformed, not ignored, and nothing is written.
- `task gate` passes.

The live check is recorded in the next combined session's acceptance issue, not here.

## Decision Log

| Decision | Reason | Rejected |
|---|---|---|
| Create goes through the editor's `save(_:mode: .create)` | One validation and one store path; the CLI cannot create what the window cannot | A separate CLI validator or a direct `ProfileStore.upsert` (two rule sets that drift) |
| No secret or client-identity field, enforced by key allowlists | Secrets stay in the app and Keychain (project rule); a lenient decoder would silently drop a password key instead of refusing it | Reading a password from stdin or a PKCS#12 path from an argument; ignoring unknown keys |
| Duplicate display names allowed, with a warning | Matches the editor; refusing would need a check atomic with the store write, and scripts should keep the returned ID anyway | Refusing duplicates in the handler (racy across the store write's suspension point) |
| Transport ceilings looser than domain rules | Every domain violation then gets the editor's field error and exit 65; raw caps applied before normalization would reject editor-valid input | Raw caps equal to domain limits (wrong for input that shrinks under trimming or NFC) |
| `maximumRequestBytes` 64 KiB | Fits a maximum valid domain request and independently caps encoded frame size before parsing | A per-operation size table (more moving parts for no gain) |
| Protocol version stays 1 | The change is an additive operation; existing operations stay wire-compatible, and an older app's refusals are already handled | Bumping the version for an additive operation |
| Only complete profiles | A command that makes a profile should make one that can attempt a connection; drafts are a window workflow | Optional `--protocol` creating an incomplete profile |
| `profile add` as a subcommand group | Leaves room for later `profile` verbs without crowding the top level | A top-level `add` |
| Option values are the next argument and may not start with a dash | A forgotten value must never swallow the next option (`--username --password=...` would save a secret as the username) | Accepting any next token, or an `--option=value` form |
| The strict scanner moved to a `StrictJSON` target shared by `ProfileStore` and `AppControl` | One duplicate-key-rejecting parser; `PrivilegedIPCCodec` keeps its own `JSONValue` and never imports it | Copying the scanner into `AppControl` |
