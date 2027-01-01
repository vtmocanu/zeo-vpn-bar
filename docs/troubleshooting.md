# Troubleshooting

## The menu bar icon does not appear

Confirm that the application is still running:

```bash
pgrep -fl ZeoVPNBar
```

Launch the canonical Development product:

```bash
Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

`open` hands launch to LaunchServices and does not attach to your terminal's stdio, and the app itself writes no console, stdio, or log output by design. If the icon still does not appear, check Console.app for a crash report instead.

## The menu bar icon disappears when a VPN connects

The icon gets wider while profiles are connected or connecting, because it shows their letters. When the menu bar has no room, for example beside a camera housing or with many other icons, macOS or a menu bar manager can hide it. The connection is not affected, and the app is not told that its icon is hidden.

You can still see and end connections from a terminal, with the tool inside the app bundle:

```bash
ZeoVPNBar.app/Contents/Helpers/zeovpn status
ZeoVPNBar.app/Contents/Helpers/zeovpn disconnect "Profile A"
```

To bring the icon back, make room in the menu bar: quit or hide other menu bar apps, or switch to an app with fewer menus. The icon is as narrow as before once nothing is connected or connecting.

## The package does not build

Confirm the active Swift toolchain:

```bash
swift --version
```

Zeo VPN Bar is developed and tested with Xcode 27.2 (Swift 6.4). The package manifest refuses Swift older than 6.3, and no other Xcode is tested. macOS 15 or newer is required. See [Installation](installation.md#requirements).

## The Xcode product does not build

Confirm the selected Xcode and inspect the canonical project:

```bash
xcodebuild -version
xcodebuild -project ZeoVPNBar.xcodeproj -scheme ZeoVPNBar -configuration Development -showBuildSettings
```

The Development product intentionally disables signing. The `ZeoVPNBar-SignedIntegration` scheme is an Apple Development fixture without LLDB attachment. It has no working helper either. For a build that can connect, see [Build Zeo with your own Apple account](build-it-yourself.md).

## The helper does not run

In an unsigned or ad hoc build the embedded helper exits at once, and the app says "not included in this build". This is expected and must not be bypassed by weakening code-signing requirements. [Build Zeo with your own Apple account](build-it-yourself.md) to get a helper that works.

## A signed app no longer starts

If you built it with a free Apple account, its permission from Apple has probably ended: that happens after 7 days. Build it again with the same team and the same identifier; see [Every 7 days, and to update](build-it-yourself.md#every-7-days-and-to-update). Do not delete the old app before its helper is removed; see [Remove the helper](build-it-yourself.md#remove-the-helper).

## The helper is not responding

The Helper page in the main window shows "Not responding", the popover shows "Helper: not responding", `zeovpn status --json` reports `notResponding`, and `zeovpn helper install` ends refused (exit 5) when the helper was already registered as it started. The helper is registered and enabled, but it has not answered for 60 seconds: at least two failed reads, at least 5 seconds apart, the last one a fresh read at or after the 60 seconds. An install that registers the helper itself keeps waiting instead, up to its own timeout (exit 75), since a freshly registered helper can be slow to start.

One possible cause is an app update. macOS does not restart the helper daemon when the app bundle is replaced, so the replaced build's helper keeps running. When that bundle has also been deleted, as a drag-to-replace update does, the app cannot verify the running helper and never reaches it; `codesign --verify <helper pid>` then fails for that process. Other causes, such as a helper that is running but not serving requests, look the same to the app.

Restarting the helper can interrupt a VPN tunnel that an earlier copy of the app opened; disconnect it first if you can. Then restart the helper in one of these ways:

- `sudo launchctl kickstart -k system/io.github.vtmocanu.zeo-vpn-bar.helper`, which stops the running helper and starts the one in the current app, keeping the registration and the approval;
- turn Zeo VPN Bar off and on in System Settings > General > Login Items & Extensions;
- restart the Mac.

Then choose Check Again. On start, the new helper attempts to tear down the VPN engines its journal recorded for the previous run before it serves any request. The attempt can leave cleanup pending: a record it cannot clear stays in its journal, and an engine account that still has processes is kept out of use. The app never restarts the helper by itself, because a helper it cannot reach may still hold another session's tunnel. To avoid this when updating, use Remove Helper before replacing the app, then Install Helper in the new one.

## The helper is incompatible

The Helper page shows "Incompatible" when the running helper belongs to another version of the app, for example an earlier one that kept running after an update. Connect is then not available. If the page still shows Remove Helper, the earlier helper answers: you can disconnect its VPNs, and remove it once no VPN is connected. Without that button, only the two ways below help. Turn Zeo VPN Bar off and on in System Settings > General > Login Items & Extensions, or restart the Mac; both can interrupt a VPN that is still connected. Then choose Check Again.

An earlier helper can also show "Paused". After Resume Helper the page then says "Incompatible", not "Ready", and the same steps apply.

## The helper is paused after it was installed again

The Helper page in the main window shows "Paused", the popover shows "Helper: paused", `zeovpn status --json` reports `paused`, and `zeovpn helper install` ends refused (exit 5). Removing the helper pauses it first, and the paused mode is kept on disk with the helper's records, which removal does not delete. A helper registered again later starts in that mode, so it refuses new connections until someone resumes it: resuming is always an explicit step. Choose Resume Helper in the app, or run `zeovpn helper resume`; either one leaves the paused mode, and the helper then reads as ready. If the helper refuses because its records need manual recovery, the app says so and offers Check Again; see the message on the Helper page.

## A VPN is listed under "Needs a newer version"

A newer version of the app saved this VPN with a setting that this version does not know. The other VPNs work. This one cannot be connected or changed here, so that no setting is ignored, and its settings, certificate and saved sign-in stay as they are. Update the app to use it again. You can delete it here; the newer version then loses it too, with its saved sign-in, its checks and its approval of names. Restore from Backup clears its checks and turns its automatic reconnect off, as it does for every VPN. Certificate files that no VPN uses any more are not removed while such a VPN is listed.

## The window says "Your profiles need attention"

A file that the app keeps on this Mac could not be used. The app does not replace a damaged file by itself. Each problem has its own block, and more than one can show at the same time:

- **Profiles could not be read.** The app could not open the profile list, for example because of its permissions. Fix the cause named in the block, then choose Try Again.
- **The profile list is damaged.** With a valid backup, Restore from Backup brings the profiles back and keeps a copy of the damaged file. Without one, only Export Diagnostic… is offered; the exported report has no secrets. A restore is refused while the saved checks cannot be read; the message says what to do. It removes the checks of every VPN first, so they are gone also when the restore then fails.
- **Your profiles were saved by a newer version.** Update the app. Restore is not offered, and the file stays as it is.
- **Cleanup records are damaged.** Until they are restored or discarded, profiles cannot be changed, deleted or connected, and Restore from Backup is not offered for a damaged profile list. Try Restore Cleanup Records first. Discard… loses pending deletions and helper lease records: saved credentials of deleted profiles may stay in the Keychain, and helper leases may stay until the helper is removed. If only the cleanup records are damaged, this block shows above the profile's page instead.

A restore keeps a copy of the damaged file. Once the normal window with your profiles is back, "A copy of the damaged file is kept" offers to remove it. This works only until you quit the app.

## VPN connections

In an unsigned build, OpenConnect profiles can be configured, but Connect is
unavailable. OpenVPN reports that its engine is not installed, except in a test
build that has it; for that build see
[OpenVPN: if it does not work](openvpn.md#if-it-does-not-work).
An incomplete OpenConnect profile needs its marked settings saved first.

The status card on a failed profile's page gives the cause and a next step:

- **Connection failed.** The connection could not be made, or one that was up ended. The card names the cause, for example a gateway that could not be reached.
- **This VPN stopped passing data.** The connection stood, but nothing arrived for some minutes, also after the app had reconnected it once. Try again; if it happens again, ask your VPN administrator. See [A VPN that stops passing data](usage.md#a-vpn-that-stops-passing-data).
- **The server's public key failed this profile's pin check.** Zeo VPN Bar never accepts a different key on its own. For a profile with one server, one pin and no portal mode, choose Review Server Key…: the app looks at the server again and shows the saved and the new pin. If macOS trusts the new certificate for that host, you can approve it with Trust and Connect. Otherwise, and for every other profile, get the full pin from your VPN administrator and enter it in the profile. How far this was tested is in [Usage](usage.md).
- **The editor could not look at the server's key.** Nothing was saved and the editor keeps what you typed. The message names the cause, for example a server that could not be reached. Try again, or enter the full pin from your VPN administrator.
- **Sign-in rejected.** The sign-in was not accepted. If a saved credential was used, Replace Saved Credential… asks for a new one and saves it only if the sign-in succeeds.
- **The passphrase does not open this profile's client certificate.** It is wrong, or the certificate file is damaged: macOS does not always tell these two apart. If you are sure of the passphrase, import the certificate again. No sign-in was sent. Zeo checks this on this Mac before it contacts the server. Only if the check gives no clear answer in time does Zeo connect first; then the certificate is opened before anything of the sign-in is sent. Your login password stays saved. If the passphrase was saved, Replace Saved Credential… asks for a new one and saves it only if the sign-in succeeds. Automatic reconnect stops after this.
- **Cleanup not finished.** A route or a DNS setting of this VPN's last connection may still be in place. Wait a few seconds. If nothing changes, choose Retry Cleanup on the VPN's page. If Details is shown there, it has the reasons, for a report.
- **Waiting for the Keychain.** Unlock this Mac and choose Try again. It does not mean that the saved credential is wrong.
- **Can't connect yet**, or an engine that is not installed: the card gives the reason instead of a Connect button.

The VPN's page also says why a route or name is not in use:

- **would capture the gateway, a resolver or this Mac's router.** Traffic to the VPN's own server, to a DNS server of this Mac or to its router would have gone into the VPN, and the helper found no route that keeps it outside. It left that range out; the other ranges work. See which route leads there now with `route -n get` and the address. The usual causes are another VPN or a script that added routes: disconnect or stop it, then connect again.
- **the local networks, the routing table or the system resolvers could not be read**, or **the network changed** while the routes were set: no routes were applied. Connect again once the network is stable.
- **overlaps a local network.** Your local network uses these addresses too and gets this traffic, not the VPN. See [When your local network uses the same addresses](usage.md#when-your-local-network-uses-the-same-addresses), also for the next three texts.
- **also your local network: the VPN keeps this range.** You joined the network while connected. Its devices with these addresses cannot be reached until you disconnect.
- **also your local network, which may not be reachable.** The helper could not confirm that this traffic goes to the local network. Turn Wi-Fi off and on, or reconnect the cable. If that does not help, disconnect the VPN.
- **was your local network and is not back in the VPN yet.** You left that network. Zeo keeps trying; to be sure, disconnect and connect again.
- **another route already holds it.** Either another program added exactly this range, or Zeo is still cleaning up an older route of its own. Zeo replaces neither. `netstat -rn -f inet` (for IPv6 `netstat -rn -f inet6`) shows whether such a route is there and which interface it uses. If it belongs to a VPN of another program, disconnect that VPN, then connect again in Zeo. Otherwise, whether a route is listed or not, disconnect all VPNs in Zeo, use Retry Cleanup if it is shown, and connect again. If Retry Cleanup does not finish, try changing networks or restarting the Mac, then use Retry Cleanup again if it is still shown.
- **Other DNS settings on this Mac** lists settings of other programs for the same names. See [Replacing your own DNS setup](replacing-other-dns.md).

In the verification lane, terminal failures distinguish a wrong pin, rejected
authentication, unreachable gateway, unusable gateway route, unsupported SAML
or HIP/CSD, invalid auth result, rejected session and engine exit. Do not retry
a pin failure by removing the pin check. Portal profiles must list every
returned gateway host as an endpoint. If cleanup is still pending, use Retry
Cleanup and wait before changing the certificate or starting another attempt.

If a certificate profile's sign-in is rejected although the password is right,
look for a warning that the client certificate expired, on the profile's page
or under its name in the popover. An expired certificate is rejected like a
wrong password. Get a new certificate from its issuer and choose **Replace…**
in the profile editor. "Details not available" on the certificate card means
that the app does not know the date; choose **Show details** there.

Connection details show the applied host addresses and MTU apart from what the
VPN server sent. The two cards on the VPN's page say how many routes and names
are in use, and what was left out and why. Diagnostics are bounded to the current attempt and clear when it ends; they contain fixed
engine messages, not gateway credentials or raw response bodies. The
[verification guide](verification.md) records measured results and pending
root, real-gateway and accessibility checks.

## A check of a local address fails

macOS asks before an app may contact devices on your local network. Without that permission, a check of a local address may fail, for example with "Could not connect" or "The query could not be sent", the same as for a host that is not there. The app cannot tell the two apart. Look in System Settings, Privacy & Security, Local Network, and turn on Zeo VPN Bar.

## A check of a VPN is skipped

The row says why:

- **"This VPN's tunnel is not ready"** passes when the VPN has reconnected.
- **"Other programs do not reach an address of this check through this VPN"**: macOS sends them another way, so the check would not show what they see. Most often the VPN has no route for the address: its gateway did not send one, or you switched it off. Look at the routes on the VPN's page. If the route is there, your local network, another program or a VPN that Zeo cannot name has the way. `route -n get` followed by the address shows which interface it is.
- **"Other programs reach an address of this check through"** another VPN: compare the routes on the pages of both VPNs before you switch one off. This VPN may have no route for the address at all.
- **"In a local network that this VPN leaves out"**: this Mac is in a network with the same addresses. The check runs again when the Mac has left it.
- **"This VPN has no route to the address"**: macOS has no way to it at all, or the tunnel does not take it. Look at the routes on the VPN's page.
- **"macOS did not say which way other programs would take"**: run the check again.

After you change something, run the check again: the row keeps its reason until the next run.

## The checks file is damaged

The Checks page then shows no checks and runs none, and the file stays as it is. **Start Over** keeps a copy beside it, named `checks.corrupt-` and an ID, and begins with an empty list. One check that needs a newer version does not count as damage: it is kept, and the others run. Start Over is not offered when the whole file was saved by a newer version, or when it is too large or not a plain file, because the app cannot know what is in it.

## Automatic reconnect stopped

The profile's row, its page and `zeovpn status` give the reason:

- **Gave up after 5 tries.** The gateway stayed unreachable. Connect when the network is back.
- **An hourly limit.** A profile gets at most 10 automatic tries and 2 automatic sign-in attempts in an hour, so that a connection that keeps dropping does not send request after request to your phone. Connecting by hand still works.
- **Cleanup is not confirmed.** The app could not confirm that the helper released the last connection. If the profile shows Retry (Retry Cleanup on its page), use it, then connect.
- **Not reconnecting after this failure.** Only these causes are retried: the gateway or server could not be reached or was lost, the route to it was unusable, the VPN stopped passing data, or the tunnel's address changed when it reconnected (for OpenVPN, also when other network settings changed).
- **The sign-in needs you.** Answer the prompt; the attempt goes on.
- **Connect was not available or was refused**, for example because the helper is not ready.

Retries can also end earlier than you expect. When several of a server's addresses do not answer, the attempt can run into the 60 second limit for the automated part of connecting, and a timeout is not retried. Brief drops are recovered by the VPN engine and never show as a retry.
