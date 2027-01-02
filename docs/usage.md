# Usage

This guide describes every build. The unsigned one below has no usable helper and cannot connect; for real connections, [build and sign Zeo with your own Apple account](build-it-yourself.md).

Zeo needs macOS 15 Sequoia or newer. There is no ready download yet. To build the unsigned application you need what [Installation](installation.md#requirements) lists. In the folder with the source, build and launch it with:

```bash
devbox install
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

A shield icon appears in the macOS menu bar. It is a dimmed outline when nothing is connected, carries a check mark when a profile is connected, an exclamation mark when a profile (or profile storage) needs you, and a cross when a connection failed. Needing you outranks a failure, and a failure outranks connected.

A round badge with a cross on the lower corner of the shield means that the last result of at least one [check](#checks) is "failed". The shield itself is about the VPNs only, so both can show at once. VoiceOver and the popover say how many checks failed.

Next to the shield, each connected profile adds its letter, in the order of the profile list. A solid letter means that the tunnel is up; a dashed one means that the profile is connecting or reconnecting, also while it waits for a sign-in or for the next automatic try. The icon shows at most three letters and then a count, such as `+2`, for the other profiles that are connected or on their way. The letter is the first one of the profile's name, or the first two if another profile already has it. You can choose another letter in the profile editor. VoiceOver reads the names of the connected profiles instead of the letters. To keep the icon narrow, turn the letters off in [Settings](#settings-and-notifications).

Opening the app again while it runs, from Finder or Spotlight, shows its main window.

Clicking the icon opens a popover:

- The header counts the connected profiles and those that need you ("1 of 2 connected · 1 needs you"). The + button creates a profile.
- Each profile has a row with a status mark, its name, its state in plain words, and what you can do now. A switch connects and disconnects; while an attempt runs, Cancel replaces it. A connected row also shows the tunnel's interface, and its address, when the engine has reported them. A profile that cannot connect has a disabled switch and the reason, for example "OpenVPN engine not installed".
- Enter (a password or certificate passphrase) and Answer (a question from the server) open the main window on that profile; see [Signing in](#signing-in). Try again re-reads the Keychain, Retry repeats an owed cleanup, and Details opens the main window on a profile that failed or whose credential was not saved.
- After a connection ends, the helper can need a moment to clean up. While the helper is paused, no VPN can connect. If a cleanup that can be retried is still owed then, the app says that this is the likely reason, and names the VPN. It cannot be certain, because the helper does not say why it is paused. The app looks at the helper again after about 1, 4 and 14 seconds. If the message stays, choose Retry on the VPN whose cleanup is owed. After the cleanup you can connect again; the app does not do it by itself.
- A profile whose tunnel dropped and is being restored shows "Reconnecting…" and is not counted as connected. An attempt you cancel shows "Cancelled", not a failure.
- "Show in menu bar popup" on a profile's page in the main window is on by default. Off hides the profile here while it is idle; it shows while it is connected or connecting, when it needs you or has failed, and while cleanup is owed. "2 hidden" below the rows says how many are left out, and opens the main window, which always lists every profile. The header counts the rows that show. The setting is kept on this Mac, outside the profile.
- A line below the rows says when two connected VPNs both have routes for some of the same addresses, and which of them is used. Details opens the first one's page, where "Same addresses as …" in the routes card lists the addresses. "Don't show again" removes the line for these two until the shared addresses change; the page keeps the list. The app does not see routes of other programs, so single addresses can differ.
- A line below the rows says when a connected VPN has routes for 5% or more of all internet addresses, for example "Work VPN has routes for about 23% of all internet addresses." The server decides which routes a VPN has, and a company VPN usually needs far fewer. Private addresses and routes that you added do not count, and neither does IPv6. Each VPN is judged alone, so two VPNs with 4% each give no line. Where another VPN has a smaller route, that one is used, but the number still counts those addresses. Zeo only tells you: it refuses nothing, and you can leave routes out in the editor. "Don't show again for this VPN" removes the line until the number is at least 5 higher, for example 28% after 23%; its page keeps the sentence in the routes card.
- "2 checks failed" below the rows opens the Checks page. It counts the last result of each check, also of one you ran yourself, like the badge on the icon and the sidebar. The notification for a failing check waits for two failed scheduled runs in a row, so the badge can show without a notification.
- Without profiles the popover offers "Add a VPN". While profile storage cannot be read it shows "Profile storage needs attention" and an Open button instead of the rows.
- Below the rows are the number of pending deletions, if any, the privileged-helper status ("Helper: not included in this build" in every unsigned build) with the application version, "Open Zeo VPN Bar…" (⌘O) and Quit (⌘Q).

"Open Zeo VPN Bar…" opens the main window. Its sidebar lists the profiles, each with its status mark and state, then VPNs that [need a newer version](troubleshooting.md#a-vpn-is-listed-under-needs-a-newer-version) of the app, if any, and the pending deletions; New Profile is below the list. The rest of the window shows the selected item.

### First run

Without profiles, the main window shows "Set up Zeo VPN Bar" with three steps, each with its real state:

1. **Install the helper.** Offers what the helper's status allows, such as Install Helper… or Open System Settings. After you approve the helper in System Settings, return to the app or choose Check Again. A build without the helper says so.
2. **Add your first VPN.** Choose GlobalProtect or AnyConnect compatible to open the editor with that protocol. OpenVPN file is not available yet, except in a build with the [import of OpenVPN files](#openvpn-files). You can do this before the helper is ready.
3. **Connect from the menu bar.** Use the profile's switch in the popover.

The page ends when the first profile is saved. It comes back when you delete the last profile, once that deletion's cleanup is finished.

### Profiles

A profile's page starts with a status card. It says what is happening, why, and what you can do next: Connect, Disconnect, Cancel or Try again, and the prompt while the profile waits for a password or a sign-in answer. A failed connection shows its cause and a next step. If automatic reconnect is waiting, the card counts down to the next try and offers Cancel, and Connect if the profile can connect now. Below the card are the connection details, what the VPN gateway reported, the diagnostics of the current attempt, and the saved credentials. Edit… is at the top of the page and Delete… at its end.

In the window you can:

- Create a profile: name, engine (OpenConnect or OpenVPN, fixed once created; in a normal build an OpenVPN profile cannot connect), and one to sixteen servers in the order they are tried, each with its own port. The editor has these tabs. General holds the name, the protocol, the GlobalProtect entry, the servers and the username; Sign-in and trust holds the authentication group, the client certificate and the server pins; Routes and DNS, described below, is there once the profile is saved (for an OpenVPN profile only in a build that has OpenVPN); Checks holds the [checks of this VPN](#checks-of-a-vpn), also once it is saved. Move a server with its up and down buttons or by dragging its handle; the first row is labelled First and the others Backup. An invalid entry is marked as you type, with its error under the field, and the footer counts the marked fields; Save keeps the editor open until they are fixed. Editing a profile can change everything but the engine. In a build with the [import of OpenVPN files](#openvpn-files), an OpenVPN profile is made from a file, and its servers and certificate change only with Import New File… on its page.
- Choose the profile's menu bar letter, on the General tab: 1 or 2 letters or digits. While the field is empty, it shows the letter the profile gets by itself. Two profiles cannot be given the same letter. If your choice is the letter another profile got by itself, that profile gets another one.
- Save and connect: saves the profile, selects it, and connects once its settings check finishes. If Connect is not available, the profile stays saved and its page shows why. If you asked for another profile in the popover while the editor was open, the window shows that one instead; the saved profile still connects. A profile with an active attempt offers Save only.
- Delete a profile, after a confirmation, which stops any attempt and moves it out of the catalog into a pending-deletion tombstone right away; removing its saved credentials and helper lease runs afterward, so a saved credential can outlive the deleted profile until that cleanup finishes. Until then the profile is under Pending deletion in the sidebar, with the outcome of each step and Retry Cleanup.
- Configure AnyConnect-compatible or GlobalProtect settings, full server pins, an optional username or AnyConnect authentication group, and an AnyConnect client certificate. Portal mode requires every gateway host the portal may return to be listed as a server.
- Let Zeo get the server's pin. For a new profile with one server (not a GlobalProtect portal), leave the pin empty. Save and Save and connect then look at the server first, without sending a sign-in, and show its certificate name, issuer, validity and full pin, and whether macOS trusts the certificate for that host, also when it does so only because of an issuer or certificate that was added to this Mac. Nothing is saved until you choose Trust and Save or Trust and Connect; Cancel, also with Return, keeps the editor open with everything you typed. If macOS does not trust the certificate or could not check it, compare the pin with your IT team or another trusted source first and tick the box that says so. The connection that follows accepts exactly the approved key. Other servers that use the same key can also receive your sign-in, if this server sends the connection to them. A saved profile whose pins you removed needs a typed pin. Automated tests cover the look with a local test server, and the questions and the approval with made-up answers; the whole way was not yet tried with a real VPN server ([#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52)).
- Review a changed server key: when a server shows another key, the connection stops and nothing repeats. Review Server Key… on the profile's page compares the saved pin with the new one; the profile must have one server, one pin and no GlobalProtect portal. Trust and Connect, offered only if macOS trusts the new certificate for that host, replaces the pin and nothing else; the saved password is then asked again, and VPN DNS may need your approval again. The command line and automatic reconnect never look at a key or accept one. Automated tests cover the look with a local test server, and the questions and the approval with made-up answers; the whole way was not yet tried with a real VPN server ([#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52)).
- Approve a VPN's names and DNS servers: connect the VPN, then choose Review… on its page. Zeo lists every DNS server and name, and the servers of this VPN that the approval counts for, with their keys (for an OpenVPN profile the certificate rules of its file), and macOS asks you to confirm with Touch ID, your Mac password or another way it offers. The names then start at once if the connection allows it. If not, the page says so, and Zeo tries again when you reconnect the VPN. Another server from that list asks again only if it sends other names or DNS servers. Both approvals are then kept. A server or key that you add to the profile later needs a new approval. When Zeo asks again, it marks each server, key, name and DNS server that you did not approve before as “New”, puts them first, and says whether the profile has them. If the profile has so many long server names that the list does not fit, each server is asked for alone, and one you remove from the profile keeps its approval until you take it back. Take Back… ends all approvals of this VPN. The `zeovpn` tool cannot approve. Approving in the app was not yet tried with a real VPN. [Approve a VPN's names](approve-names.md) explains the question in plain words.
- Leave out routes of a profile (of an OpenVPN profile only in a build that has OpenVPN): the editor of an existing profile then also has a tab, Routes and DNS, with one switch per route the VPN reported at its last connection since the app started. A route that is off is left out of this VPN, also from its wider routes. Its addresses may then use another VPN, or your normal network outside any VPN, or have no route at all. Default and nearly default routes have no switch, and at most 64 routes can be off. A change applies at the next connection. The info button beside a title has the longer explanation. The tab warns when a DNS server of the VPN needs a route that is off. Below the switches you can add up to 64 routes of your own: an address, or a range of at least /8 (IPv4) or /16 (IPv6). They are asked for beside the ones the VPN reports, and are the only ones when it reports none. What you switched off and what the VPN excludes still win, and the server decides what it lets through. One exception: a range that an OpenVPN server excludes in a form that Zeo cannot read can go into the VPN through a route you added; see [OpenVPN](#connecting-with-openvpn). When the Mac is on a local network with some of the same addresses as a route you added, the tab says so at that route, unless one of your switches turns the whole route off. The network of a virtual machine or a container can count as a local network, too. The tab looks once, when the editor opens, and you can still save the route. The demo does not look at your networks. The tab also shows "Everything through this VPN", which is planned and cannot be switched on yet. Under Names you can add up to 32 names that the VPN's own DNS servers answer, beside the ones it reports. A name covers everything below it, so `dev.example.com` also stands for `mail.dev.example.com`; enter the narrowest name that works. It needs a dot, and must not be or end in `local`, `localhost` or `arpa`. It works only with DNS servers that the VPN sends, or with your own. A name that the approval of the VPN's DNS does not have yet waits for a new approval, which Zeo asks for on the VPN's page while it is connected; names already approved can still work. Removing a name needs no approval. Some gateways send more names than Zeo uses. While the VPN is connected, the tab lists them with a tick box each, and "Add Names…" on the VPN's page opens it. Zeo ticks none by itself; names that you added already have a tick. Tick only names that belong to the organization that runs the VPN; you then save, reconnect and approve all of them once. "Select All" leaves out names with a warning: those that touch a name or the server of another of your VPNs, and endings such as `co.uk` that many organizations can share. Zeo knows only the most usual of these endings, and it knows the names that another VPN's gateway sends only while that VPN is connected, so a warning can be missing. If the gateway later sends other names there, Zeo does not use them by itself, and the names you added stay. Under DNS servers you can set up to 3 IPv4 addresses. They are used in place of all DNS servers the VPN sends, also when it sends none, and Zeo never goes back to the VPN's own by itself. A route of the VPN must lead to every one of them, or none is used. A server that your normal network or another VPN uses, too, may still not work. If the servers differ from the ones in the approval of the VPN's DNS, it needs a new approval on the same page, and until then the VPN answers no names at all. An older version of the app cannot use a profile with a setting from this tab that it does not know. It lists that VPN under ["Needs a newer version"](troubleshooting.md#a-vpn-is-listed-under-needs-a-newer-version) and uses the others or, if it is from before that list, can read none of your profiles. Before you go back, remove from every profile what the older version cannot read: added names, DNS servers or routes, and a switch for the VPN's own routes or names that is off: switch it on again. Routes that are only switched off one by one can stay if the older version can read those. [Going back to an older version](build-it-yourself.md#going-back-to-an-older-version) has all the steps.
- Use only your own routes or names: the same tab has a switch for the routes that the VPN reports and one for its names. Both are on at first. With the routes off, only the routes you added go through this VPN; what the VPN excludes, and what you left out, stays out. An excluded range that Zeo cannot read, as an OpenVPN server can send it, can go into the VPN if a route you added covers it; see [OpenVPN](#connecting-with-openvpn). With the names off, only the names that the VPN reports are left out: its DNS servers still answer the names you added, unless you set your own servers. If your approval has names that the VPN reports, the names you added need a new one, which Zeo asks for on the VPN's page while it is connected, and until then this VPN answers no names. An earlier approval that you gave in Zeo is kept, so it counts again when you switch the names on. One that an administrator gave with the approval tool does not count any more once you approved in Zeo, so switching the names on can then need another approval. Names also need a route to the DNS server and the address beside it, so add one when the routes are off. A gateway that sends more routes than Zeo can take still ends the connection, also with the routes off, because what it excludes could be missing. A VPN without any route says so on its page and in its popover row, also before it connects. Changes apply the next time the VPN connects. Leaving out a route passed a root test with test servers. In an earlier build, a name that the user added worked with a real VPN, after an administrator's approval. Your own routes and DNS servers, these two switches, and the approval in the app have only automated tests so far; the root test for the approval has not run yet.
- See which client certificate a profile uses and when it expires: the certificate card on Sign-in and trust shows its name and expiry date. From 45 days before the expiry, the card, the profile's page and its row in the popover show a warning; after the expiry they say that it expired. The warning never blocks a connection. For a certificate that was imported before the app kept these details, the card says "Details not available": choose Show details and enter the certificate's passphrase once. This needs no Save and does not disturb a running connection.
- Forget or replace saved credentials. Remember choices belong to the Connect prompt; the profile editor does not store passwords.
- Open Helper, under This Mac in the sidebar, to see the privileged helper's state and its next step, and to install, remove, resume or recover it. An unsigned build has none of these actions. The page refreshes when you return to the app and on Check Again. The sidebar item shows the state in short, with a mark after a failed action. A profile's page shows one line with Open Helper only while the helper prevents connecting.
- Restore damaged profile storage from a valid backup, and restore or discard damaged cleanup records. Each problem has its own block with its actions, or the reason why a restore is not offered. You can also remove a retained copy of a restored file; removing that copy only works in the same session, not after a relaunch.

In an unsigned build the embedded helper exits at once. Such a build reports "not included in this build", offers no helper actions and never shows Connect for an OpenConnect profile, because that engine needs the helper. An OpenVPN profile can connect only in a test build that has the OpenVPN engine. Launching a second instance of the app is not prevented.

In a build with a usable helper, Connect offers a secure prompt for any missing
login password or certificate passphrase. When both are
missing, it asks for both before it checks the certificate, so you may type the
login password although the passphrase turns out not to open the
certificate. No sign-in is sent then. Remember starts unchecked, except
when replacing an existing saved credential. Gateway challenges show
**Requested by the VPN server** and fixed text/password/select controls;
second-factor answers are not saved. Connected profiles show host addresses
and MTU, and what the VPN server sent under **Reported by the VPN gateway**.

Two cards show the routes and names. **Routes through this VPN**
has the number of routes the helper installed, the ranges the gateway asked for,
what the helper left out and why, and the addresses that another connected VPN
has routes for too. A range that a local network uses too can be left out of the
VPN; see [When your local network uses the same addresses](#when-your-local-network-uses-the-same-addresses). **Names resolved by this VPN** has the state of DNS, the
names the gateway asked for and what was left out. The helper reports how many
routes and names are in use, not which ones, so the lists say what was asked for.
Until it has reported, the page says that it waits for the report. After the
connection ended, the cards show what the helper last reported about it.

A gateway can send search names that Zeo does not use, for example a second
suffix. The names card lists them under **Also sent by the gateway, not used**.
**Add Names…** opens the editor on its Routes and DNS tab, where you tick the
names to add, as described above. Some names have a line that says why they
cannot be added; the button is also missing while the profile cannot be edited.

Under the routes, the page also says when the VPN reported a route for all IPv4
or all IPv6 addresses, which Zeo does not use. It says so, too, when the VPN sent
no list of networks to include although such a VPN would normally carry your
traffic: all of it, or only your IPv4 or only your IPv6 traffic. Zeo does not do
that yet: add the networks you need on the Routes and DNS tab. The names and
these sentences have only automated tests so far.

**Other DNS settings on this Mac** appears below them only when there is
something to say: another DNS setting lists one of the names this VPN's
gateway sent or its profile adds, or a name below it; macOS lists a DNS server with a loopback
address, which is usually a forwarder on this Mac and fine if you still need
it; or not all settings could be read. The app reads them when you open the
page or the VPN's names change. It cannot tell which entry macOS uses, and it changes none of
them. Names that were added only to the approval can be missing from this comparison. To
move from your own setup to Zeo, see
[Replacing your own DNS setup](replacing-other-dns.md).

Diagnostics show the current attempt's bounded lines and clear when it ends.
What was measured with real connections, and what not, is in
[local verification](live-helper-verification.md).

### OpenVPN files

For a guide from the file to the connection, see [OpenVPN: import a file and connect](openvpn.md). This part has the details.

Only a build that defines `ZEOVPN_OPENVPN` has this import, and no normal build does yet. It saves an OpenVPN file as a profile. **Such a profile connects only if the app also contains the OpenVPN program.** Without it the build still offers Connect, but the attempt fails. For a build with the program, see [Connecting with OpenVPN](#connecting-with-openvpn).

Choose "Import OpenVPN File…" below the profile list, or "OpenVPN file" on the setup page. In such a build the editor of a new profile no longer offers OpenVPN, because an OpenVPN profile comes only from a file. If the file names other files, such as a certificate or a key, the window asks for each of them; the app opens none by itself. A PKCS#12 file (`pkcs12`) also needs its passphrase. If the OpenVPN file has no `ca`, the other certificates in the PKCS#12 file decide which server is accepted, and the window names them.

Before anything is saved, the window shows:

- the servers, with port and UDP or TCP, and what the sign-in needs;
- your certificate and when it expires;
- the networks and names that the file sends through the VPN, and its DNS servers;
- what is not applied, for example sending all traffic through the VPN, and what is not needed;
- a warning if the server uses old settings, such as compression or AES-CBC.

A file is refused as a whole, and nothing is saved, if it has something the app does not allow, does not know or cannot check. Each reason names the line or the option. Examples are options that start a program, broken encryption, a server with an IPv6 address, and a PKCS#12 file inside the OpenVPN file. The limits are 64 KB, 2,000 lines and 16 servers.

Save puts the private key and the TLS key into your Keychain. The file still contains them, so delete it if you do not need it. A username and password in the file are not taken.

The profile's page and its editor show the servers. As long as the import can be read, they also show the username you entered if the VPN needs one, when the certificate expires if there is one, and the warning about old settings if there are any. The username is changed on the page. A certificate that expires soon gives the same warnings and the same notification as for an OpenConnect profile; a new import counts as a new certificate. The servers and the certificate of such a profile change only with a new import, on the profile's page: "Import New File…". If a part of an import is missing or damaged, or if its servers were changed by an older version of the app, the page says so and offers the next step. After a restore of the profiles from a backup, a deleted OpenVPN profile can come back without its key; import a file for it again. Deleting the profile also deletes its keys. The rest of the import (servers, certificates and username, but no key or password) stays in a file on this Mac until the profile is also gone from the backup of the profiles and the app has started again.

### Connecting with OpenVPN

This part describes a test build that contains the OpenVPN engine. No released version does.

**What the VPN asks for** comes from the imported file, and Zeo asks for all of it before it connects:

- **Certificate.** A certificate and key from the file need no question. If the key is protected, Zeo asks for its passphrase. You can have it remembered.
- **Username and password.** You enter the username with the import, and can change it on the profile's page. Zeo asks for the password when you connect. You can have it remembered. After a new username Zeo does not use the saved ones: it asks for the password again and, if the key needs one, for its passphrase.
- **Code.** If the file announces a code (`static-challenge`), its field has the text from the file, for example "Code from your app". The code is always hidden while you type, and never saved.

**A question from the server.** Some servers ask for a code only after the password. Zeo ends this connection before it shows the question, so other VPNs do not wait for you. It sends your answer only to the same server at the same address, once, and never saves it. If the server asks again, Zeo shows the new question, up to 8 in one attempt. If the server does not answer after a question, the attempt fails; connect again to start the sign-in from the beginning.

**Several servers.** Zeo tries the servers in the order of the file, or in a random order if the file has `remote-random`. It goes to the next one in two cases: the server's name has no address, or nothing at all came back from the server and the helper confirmed that nothing of that try is left. It waits up to 10 seconds for a first answer. Once a server has answered anything, Zeo tries no other server in this attempt, whatever happens then. So your sign-in never goes to a second server after one that may have received it. The whole attempt can also end earlier, because connecting has a limit of 60 seconds. If a name has several addresses, Zeo tries one address of each server first, then the others.

**Your own routes, names and DNS servers** are set on the Routes and DNS tab. They apply as for an OpenConnect profile. The VPN's names work only after you approve them once with Review… on the profile's page. In place of server keys, the approval counts for the certificate rules of the imported file: which certificate authority or fingerprints a server must have, and under which name. Zeo shows a fingerprint of these rules. The window says so when the file does not name the server: any server certificate from the file's authority is then accepted. It also says so when you imported another file after the VPN connected; then cancel and reconnect first. A server outside the approved list, or a new file with other rules, needs a new approval.

**A range that the server keeps outside the VPN.** A server can take a range out of its own routes. If Zeo cannot read that range, for example because the server gives a name in place of an address, it ends the connection and shows the range: its traffic would otherwise go into the VPN. Zeo does not connect again by itself then. Ask your VPN administrator for an address in place of the name. Until then you can turn off "Use the routes this VPN reports" in the profile and add the routes you need. When the server sends no other route that Zeo uses, when the profile does not use the routes this VPN reports, or the range is the VPN server itself, the VPN stays connected and the window says that a route could not be read. If a range for which the VPN would stay connected first comes when the connection is set up again, the VPN ends once, because its settings have changed, and Zeo can connect again by itself. Zeo notices this by the number of routes that it cannot read: if the range takes the place of another such route, and nothing else changes, the VPN stays connected with the same message. If one of your own added routes or the VPN's own network covers that range, its traffic goes into the VPN then.

**A silent server.** Zeo connects again when nothing comes from the server for the time that the file or the server sets. If they set no time, switch this off or make it very long, Zeo still connects again when this Mac has sent into the VPN for 10 minutes and nothing at all came back. It does so once, and again only after something came through the VPN. A VPN that nobody uses is left alone by this second check. If the server then wants a new password or code, the connection ends, and the next Connect asks for it. Zeo never sends a code twice.

**Not supported:**

- sending all traffic through the VPN; only the networks that the server names and the routes you add go through it, without the ones you switch off
- signing in with a browser, approving a push that the server announces, smart cards, and a code that the server asks for while the VPN is connected: the connection then ends, and you sign in again
- servers that have only an IPv6 address
- bridged networks (`dev tap`), static-key mode, `fragment`, and HTTP or SOCKS proxies
- options that start a program

**What has been tried.** So far only parts of this were tried. The app itself has never connected with OpenVPN, not even to a test server. Zeo's OpenVPN program was tested with test servers on the same Mac, also with a question from the server, with reconnects and with the renewal of keys. The change between servers was tested only in the app's own code, without a server. Sleep and a change of network have not been tried.

## Signing in

Choose Enter or Answer in a profile's row. The main window opens on that profile with the sign-in. Cancel there ends the connection attempt.

The attempt waits while you use another app, and the window keeps a half-typed answer. Its fields are emptied when you choose another profile. They are also emptied when the screen locks or the Mac goes to sleep; if the app cannot find out about sleep, sleep alone does not empty them.

"That sign-in prompt has already ended. Nothing was sent." means that the sign-in you saw was no longer current when the app handled your answer: the attempt had ended, or it was asking for something else.

## Checks

**Checks** in the main window's sidebar holds tests that you define for this Mac, at most 16. A check does one thing, once:

- **System lookup:** looks a name up with whichever resolver this Mac uses at that moment.
- **Ask a resolver:** sends one unencrypted question to the resolver's address, port 53. It asks for IPv4 addresses, or for IPv6 when the network you expect is IPv6.
- **Open a connection:** connects to a host and port, sends nothing, and closes.
- **Website answers:** asks for one page and shows the status of the answer. See [Website answers](#website-answers).

The expected result is optional. Without one, the check shows what it saw, without pass or fail. The form says where the check sends traffic, and **Try It Now** runs what you typed without saving it.

A new check runs every minute while the app is open, also when this Mac is on another network, unless you choose something else in its form: every 5, 15 or 60 minutes, or "Only when I ask". "Schedule for new checks" in [Settings](#settings-and-notifications) changes what the form starts with. For a check with a schedule, the first run comes after one interval, and after sleep a check that missed several times runs once, about 30 seconds after the Mac woke. At most four checks run at a time, the others wait for their turn, and a check never runs twice at once. While a check runs every minute, a version of the app from before that schedule runs no checks, and leaves the file alone.

A check that a newer version of Zeo made, with something that this version does not know, does not run here. It is kept as it is for the newer version, its list says so, and the other checks run. It goes only with its VPN, or when you restore the profiles from the backup.

A check with a schedule and an expected result can have "Notify me when this starts failing". You get a notification when two scheduled runs in a row failed. The check counts as failing until two scheduled runs in a row passed, and only then can it notify again; runs you start yourself do not count. A run also does not count when this Mac had no network or slept while it ran. While a check has this option, a version of the app from before the option runs no checks: it says that they were saved by a newer version, and leaves the file alone.

What a result does not say:

- Traffic goes out over this Mac's network at that moment. A pass does not prove which way it went, or that a VPN carried it.
- **Refused by all addresses** counts the addresses returned during this check. The name can have others.
- **Could not connect** leaves the cause open. See [Troubleshooting](troubleshooting.md#a-check-of-a-local-address-fails).

While there is no sidebar, on the setup page and while the profiles need attention, **Checks…** at the bottom of the window opens the same page.

A check only reads. It never connects or disconnects a VPN, and never changes DNS or routes.

### Website answers

This check belongs to this Mac, not to a VPN. It runs whether or not a VPN is connected, and uses the way that this Mac uses at that moment. So for a page that only a VPN reaches, the check fails while that VPN is off, and can notify you. A name in the address is then looked up on the network you are on, which can see it.

Type the address of a page, such as `https://example.org/status`. Without `https://` or `http://` it is `https`. An `http` address is asked for without encryption, and the form says so.

An address with a user name, a password, a `?` or a `#` is refused, because those parts can hold a secret and checks are saved as plain text. The path is saved and shown as you typed it, so leave out a path that is itself a secret.

It passes with:

- **Success or redirect:** a status from 200 to 399. This is what a new check starts with.
- **Success:** a status from 200 to 299.

The check sends one request, never through a proxy. It sends no cookies, no sign-in and no client certificate, follows no redirect, and reads only the header of the answer. For a redirect it shows the host that the answer names.

What a result does not say:

- **Answered** says nothing about what the page shows. A sign-in page or an error page can also answer with 200.
- **The server's certificate is not trusted** can differ from your browser: the check uses this Mac's trust settings, but fetches no missing certificate. The page is then not asked for.
- The check does not fetch revocation information. A revoked certificate may be accepted if that information is not available.
- On a network that needs a proxy, the check can fail while your browser works. If the direct way fails, macOS itself may still contact a proxy that is set on this Mac, which then learns the server's address, port and, with `https`, its name; the check sends no request through it.

While such a check exists, a version of the app from before it runs no checks, and leaves the file alone.

### Checks of a VPN

A VPN can have checks of its own, at most 16, and 48 for all VPNs together. This Mac keeps its own 16. Add them on the **Checks** tab when you edit the VPN; each one is saved at once, also if you then cancel the editor. The Checks page shows them in a group for each VPN, and the VPN's own page shows them too.

Such a check uses only this VPN's tunnel, and never another way. It can ask a resolver, or open a connection. A connection to a name needs the address of the resolver to ask, because this Mac's own resolver could send the name outside the VPN. The name is sent unencrypted, so the VPN's network can read it.

A check with a schedule runs once after the VPN connects, and then on its schedule while it stays connected. The run after connecting shows its result, but does not count towards the two failed runs of a notification, unless the check's scheduled time comes while that run still waits for its turn. A check without a schedule runs only when you ask. With many checks that time out, a round can take longer than a minute. A check that comes due while it already waits is not lined up a second time. A waiting check is dropped when the tunnel breaks or you change the check.

**Skipped** is not a failure. It never marks the icon and never notifies. When the VPN disconnects or its tunnel breaks, its checks are skipped at once, and a failure they had is forgotten. When a local network is left out of the VPN, or comes back to it, earlier results are forgotten too and the checks with a schedule run again. A check is skipped while:

- the VPN is not connected, or its tunnel is not ready, for example while it reconnects;
- macOS has no way to the address at all. If a name has several addresses and macOS has no way to only some of them, Zeo tries the others: if one of them connects, that is the result, and otherwise Zeo says that not every address could be tried;
- the address, the resolver's address or, when the check connects to a name, one of the addresses found for it is in a local network that Zeo left out of the VPN. Other programs may reach the local network there and not the VPN, so neither a pass nor a failure would be true for them;
- other programs would reach one of these addresses another way than through this VPN: over your normal internet connection, because the VPN has no route for the address, over your local network, through another VPN, or as another program has set it. Zeo asks macOS before and after each check, and names the other VPN when it is one of Zeo's and that is certain. If macOS does not say which way it is, the check is skipped too;
- the address is an IPv6 address.

What a result does not say:

- A pass means that the host was reached through this VPN, and that macOS would send other programs' ordinary traffic to that address the same way at that moment. A program can still choose another way for itself.
- A network filter of another program can take over a connection before the way is chosen.
- After sleep, or when this Mac loses its network, a VPN can look connected for a while although nothing gets through. Its checks can then fail instead of being skipped. If that lasts after the Mac has its network again, two scheduled failures in a row can notify you if the check has that option.

How far this was tried: in a root test with test servers, these checks stayed in their own VPN's tunnel or sent nothing. The test server did not answer them. A root test in which a DNS server answers through the tunnel has not run yet, and no check of a VPN was tried with a real one.

Deleting a VPN deletes its checks. Restoring the profiles from a backup removes the checks of every VPN and keeps those of this Mac. While a VPN has a check, a version of the app from before these checks runs no checks at all, and leaves the file alone.

## Automatic reconnect

The VPN engine recovers a brief drop by itself, with or without this option. When it cannot, the connection ends. With "Start a new connection automatically if this one ends" turned on, the app then starts a new one. The option is on the General tab of the profile editor, is off by default, and takes effect when you save, also for a connection that is already up.

- Only an established connection starts a sequence. A first Connect that fails is not retried.
- The app retries when the gateway cannot be reached, the connection to an OpenVPN server is lost, the route to it is unusable, the VPN stopped passing data, or the tunnel's address changed when it reconnected (for OpenVPN, also when other network settings changed). It does not retry after any other failure, such as a rejected password, a server key mismatch, VPN routes that were lost or could not be applied, a session the gateway ended, a timeout or an engine error.
- There are up to 5 tries, after 2, 5, 15, 30 and 60 seconds. The count starts again only after a connection has stayed up for 10 minutes. If the app finds at the end of a pause that the Mac slept during it, a full pause follows.
- A profile gets at most 10 automatic tries in an hour, and at most 2 that may have signed in. Each of those can send a request to your phone.
- The profile's row shows "Reconnecting, try 1 of 5" with Cancel, and its page also counts down to the next try. Connect on the page replaces a waiting retry; a try that is already under way is cancelled first, with Cancel.
- A try that needs a password, a sign-in answer or the Keychain stays open as an ordinary connection attempt, and the retries stop.
- Disconnect, Cancel, a manual Connect, editing or deleting the profile, removing the helper, entering or leaving storage recovery, turning the option off and quitting all cancel a waiting retry.
- When the retries stop, the row and the page say why. See [Troubleshooting](troubleshooting.md#automatic-reconnect-stopped).

The option is kept on this Mac, outside the profile. A successful restore of the profiles from a backup turns it off for every profile.

### A VPN that stops passing data

The app watches every connected VPN whose names use the VPN's own DNS servers. Every 30 seconds it asks them for one name of the VPN, only through the tunnel.

- **The DNS servers do not answer for 90 seconds.** The profile's page and its row in the popover say "This VPN's DNS servers do not answer. Its names may not work.", and so does `zeovpn status`. The VPN stays connected.
- **Also nothing at all arrives through the tunnel for 3 minutes**, and one of these servers had answered before. The app reconnects the VPN once, with the sign-in it already has. If data arrives again, a notification says so.
- **Nothing arrives for another 3 minutes after that, and it is at least 90 seconds since something else on this Mac first sent into the VPN in vain.** The app ends the connection and says that the VPN stopped passing data.

This happens with and without automatic reconnect. The times start anew after a wake, while the Mac has no network, and while the VPN engine repairs the connection. A VPN that still receives anything is never interrupted, and one whose DNS servers never answered only gets the warning. A VPN that nobody uses while its DNS servers are down is reconnected once and then keeps the warning. A program that uses the VPN in the background counts as use. If the app cannot ask any DNS server of the VPN, the connection details say that it cannot notice if the VPN stops passing data. This has been tried with a test server only, not yet with a real VPN gateway.

### When your local network uses the same addresses

Your home, a hotel or an office you visit can use the same private addresses as a network behind the VPN: many routers come with the same range. Each address can then lead to only one of them.

If a private local network of ordinary size (IPv4 /16 or smaller, IPv6 /64 or smaller) holds all addresses of one of the VPN's routes, the VPN leaves them to the local network:

- Your local devices, such as a printer, should stay reachable. The VPN's machines with these addresses are not, and **traffic to these addresses goes outside the VPN although the VPN shows as connected**. The VPN's other routes stay.
- It is the same when you join such a network while connected. The helper checks every 5 seconds and takes its route out when two checks in a row find that network. If it cannot confirm that the local network has the addresses again, the card says that it may not be reachable.
- The popover says "Part of this VPN may go outside it", a notification can say it too, and the routes card lists the range with "overlaps a local network".
- When you leave that network, Zeo tries to put the route back by itself. Until it is back, the card says so.

In these cases it is different:

- **The VPN has a wider route**, and your network is only a part of it. Normally macOS has a route of its own for your network. The VPN then keeps its route, only the addresses of your network stay local, and Zeo does not report this.
- **The local network is larger, or its addresses are public.** It could be a network that wants to draw the VPN's traffic to itself, so the VPN gets its routes if macOS allows it. If the network has exactly the same range as a VPN route, macOS can keep the network's route. The card then says "another route already holds it", and there is no notification.
- **A DNS server of the VPN has one of these addresses.** If you are already in the network when you connect, Zeo does not use that server. Without another one it does not apply the VPN's DNS, and names that only the VPN knows do not work. If you join the network later, Zeo keeps the route to that server, and local devices in that range cannot be reached until you disconnect. If macOS replaces that route anyway, the VPN can disconnect.
- **The route would take the way to this Mac's router.** Zeo leaves it out.

What you can do:

- To reach the VPN's machines, use another network, for example your phone's hotspot. If it is your own router, you can give your home network another private range; your devices then get new addresses.
- On a network you do not trust, disconnect the VPN and do not use these addresses: a device there can pretend to be a machine of the VPN.

Automated tests cover these rules, and how macOS chooses between such routes was measured with simulated network interfaces. A Mac that changes between two real networks has not been tried yet.

## Connect at login

"Connect when I log in to this Mac" is on the General tab of the profile editor and off by default. It needs "Open Zeo VPN Bar when I log in" on the Settings page. The app shows it only on the exact builds of macOS where it was tested that the app can tell a login from any other start; so far there is none. After a macOS update the option is hidden and nothing connects at login until the new build was tested.

- Only a login connects. Opening the app by hand, also after it quit, connects nothing.
- A VPN starts once the helper is ready, this Mac has a network connection, and no cleanup of an earlier connection is owed, also by another profile. While it waits, the app asks the helper for that cleanup again every 10 seconds.
- The VPNs that are ready start one after the other, in the order of the profile list, so one that is not ready yet can start after one below it. The next one waits until the one before is connected, has ended, or waits for something you have to type.
- A VPN that is not ready within 2 minutes is not started, and its page shows "Did not connect at login" with the reason. The 2 minutes start again after each VPN before it. Nothing starts later than 10 minutes after the app started.
- It can ask for your password or send a sign-in request to your phone. It also changes routes and DNS without anyone at the Mac.
- Connect, Disconnect, editing, renaming or deleting a profile drops its waiting start. Quitting, removing the helper and turning "Open Zeo VPN Bar when I log in" off, also in System Settings, drop all of them.

The option is kept on this Mac, outside the profile. A successful restore of the profiles from a backup turns it off for every profile.

## Settings and notifications

Settings, under This Mac in the main window's sidebar, has the app's own options. They are kept on this Mac.

- "Open Zeo VPN Bar when I log in" starts the app in the menu bar after you log in, without a window. It was not yet tried with a real login. By itself it connects nothing; see [Connect at login](#connect-at-login). macOS keeps this setting, so the checkbox shows what macOS reports: if you turn the app off in System Settings, under Login Items, the checkbox is off too, and the page offers to open System Settings, where you turn it on again. A build without the live helper does not include it and says so.
- "Show a letter for each connected VPN in the menu bar" is on by default. Off shows the shield alone, whatever is connected; the letters you chose are kept.
- "Ask before quitting while a VPN is connected" is on by default. Quit in the menu bar popover, and ⌘Q or Quit in the app's menu while the main window is in front, then name the VPNs they disconnect and wait for your answer. Escape keeps the app running, and pressing ⌘Q again changes nothing. Return quits in the popover only. `zeovpn quit`, logging out, restarting and shutting down never ask. Quit and ⌘Q also ask, whatever this option says, while the profile editor or a check form has unsaved changes; Return and Escape then keep the app running. While a form or the Checks sheet is open, ⌘Q asks at its bottom. If a dialog covers the place for a question that is due, ⌘Q only beeps.
- "A VPN needs me to sign in" notifies you when a VPN waits for a password, an answer or a locked Keychain. The notification goes away when the question does.
- "A VPN drops or fails to connect" notifies you when a connection ends without your doing. It stays until you connect again. While automatic reconnect tries again, that one notification stays and the tries add none; it goes away when a try connects or asks you something. If you were asked and that try then fails, you get a new one. When automatic reconnect gives up after at least one try, a second notification says that the VPN stays disconnected and takes the place of the first.
- The same option also notifies you when a part of a connected VPN may go outside it, because of a local network with the same addresses: at the connect, or later when you change networks. The profile's row in the popover says so for as long as it lasts, and the routes card lists the ranges. The notice goes once the VPN's routes are back. See [When your local network uses the same addresses](#when-your-local-network-uses-the-same-addresses).
- "A VPN reconnects by itself" notifies you when automatic reconnect has restored a connection and it has held for one minute; time asleep does not count. It goes away when that connection ends. It also comes when the app has reconnected a [VPN that stopped passing data](#a-vpn-that-stops-passing-data) and data arrives again. There is none if the connection drops earlier, if the VPN engine is repairing the tunnel at that moment, or if you answered a question for it.
- "A client certificate expires soon" notifies you when the warning on the profile's page starts, 45 days before the expiry, and again at 7 days. Each comes once per certificate, also if you restart the app, and none is new on the last day. A restart of the app removes it from Notification Center; the warning in the app stays.
- "A check starts failing" notifies you about the [checks](#checks) that have the option for it. There is one notification for all of them. When another check starts failing, a new one takes its place, such as "2 checks are failing", also if you dismissed the first. The number is not changed when some of them recover, and the notification goes away when none is failing any more. It does not say which check, because a check's title contains a host or an address. After a restart of the app the counting starts again.
- "Show profile names in notifications" is off by default, because notifications can show on the lock screen and while you share your screen. The app never puts a gateway's host, an address or text from the server into a notification. A profile's name is shown as you wrote it, so a profile named after a host shows that host once this option is on.
- "Play a sound when a VPN drops" is on by default. The sound comes when a connection has ended without your doing and is still gone 5 seconds later, and when automatic reconnect gives up. The notification comes at once, as before.
- "Play a sound when a VPN connects" is on by default. After a drop that automatic reconnect repaired within those 5 seconds, both sounds stay silent. The sound leaves no banner and no entry in Notification Center.
- "Schedule for new checks" is "Every minute" by default. The form of a new check starts with it, and you can choose another there. The checks you already have keep theirs.

macOS plays the sounds, so they follow your notification and Focus settings: without the permission there are none. Several VPNs at almost the same moment make one sound. There is none when you disconnect or quit, for a VPN that could not connect, or in demo mode. If sounds are turned off for the app in System Settings, the page says so and opens System Settings.

No notification is posted while the profile's own page is in front of you in the main window, with its status card, or for a certificate its warning, in full view. A failing check counts as seen when its row on the Checks page is in full view. A click on a notification opens the window on that profile or on the checks, and does nothing else. macOS asks for permission when the first notification is due. Until then no sound is played. If you refused it, the page says so and opens System Settings.

## Demo mode

"Show example VPNs", at the end of Settings, is for screenshots. The menu bar icon, the popover and the main window then show invented VPNs and checks instead of yours. You can connect, edit and delete the examples; any password is accepted, and nothing of it reaches your profiles, your Keychain, the helper or the network.

- Your own VPNs stay connected and reconnect as usual. While they are not shown, Settings says how many of them need you or disconnected, without a name.
- Notifications that are already there are removed, and new ones wait. After you turn demo mode off, those that still matter come once.
- Quit asks if your own VPNs are connected, and says how many, also if you turned that question off for normal use.
- Every start of demo mode begins with the same examples, and a restart of the app shows your own VPNs.
- A server's key is invented too: a new example without a pin, and Review Server Key… on Office, show a made-up certificate and connect to nothing.
- It does not start while a form is open in the main window.

Demo mode does not hide other apps, their menu bar icons, or what `zeovpn` prints: the tool always speaks about your own VPNs.

## Command line

The app bundle ships a `zeovpn` tool at `ZeoVPNBar.app/Contents/Helpers/zeovpn`. It reads the running app's state from a terminal, connects and disconnects profiles, creates, shows and renames them, installs, resumes and removes the helper, and quits the app; it adds no capability the popover and window do not already have, and it never talks to the privileged helper itself: helper commands ask the app, which runs its own helper actions. To use it by name, link it into a folder on your `PATH`, for example `mkdir -p ~/bin` and `ln -s /Applications/ZeoVPNBar.app/Contents/Helpers/zeovpn ~/bin/zeovpn`, if `~/bin` is on your `PATH`. The contributors' [unattended live session](verification.md#unattended-live-sessions) drives the app through these commands.

```bash
zeovpn status            # every profile, its state and, while connected, its interface and received settings
zeovpn status --json     # the same as one JSON document with sorted keys
zeovpn status --refresh  # the same, after the app reads the helper again
zeovpn logs              # the current attempt's retained diagnostic lines, every profile
zeovpn logs "Profile A"  # one profile, by exact display name or profile ID
zeovpn logs --follow "Profile A"   # keep printing new lines until Ctrl-C or the app quits
zeovpn logs --follow --json        # one JSON object per line
zeovpn connect "Profile A"         # start an attempt and wait until it is final
zeovpn disconnect "Profile A"      # cancel or disconnect and wait until it is final
zeovpn profile add --protocol globalprotect --gp-entry gateway \
  --endpoint vpn.example.com --username user --pin pin-sha256:...  "Profile C"   # create a profile
zeovpn profile show "Profile C"    # one profile's settings that are not secret
zeovpn profile rename "Profile C" "Profile D"   # change only its name
zeovpn helper install              # install the helper as the app's Install Helper does, and wait until ready
zeovpn helper install --no-wait --json   # for scripts: exit 0 if no approval is needed, 4 if it is
zeovpn helper remove               # remove the helper as the app's Remove Helper does, and wait
zeovpn helper resume               # resume a paused helper as the app's Resume Helper does
zeovpn quit                        # quit the app as the popover's Quit does, and wait until it has exited
zeovpn connect --json-lines "Profile A"          # for scripts: the attempt's token, each state, the result
zeovpn disconnect --attempt TOKEN "Profile A"    # disconnect only that attempt
zeovpn quit --expect-attempt TOKEN               # quit only while that attempt waits for a sign-in answer
```

`status` shows each profile's state in words (they can differ from the window's, for example "Failed: " and the cause where the window says "Connection failed"), plus a stable machine token per state in `--json` (`disconnected`, `connecting`, `waitingForCredentials`, `waitingForChallenge`, `waitingForKeychain`, `finalizingCredentials`, `connected`, `connectedWithPersistenceWarning`, `disconnecting`, `cleanupPending`, `failed`) and a cause token for `failed`. `--json` also gives the helper state as a token in `app.helper` (`notIncludedInThisBuild`, `notInstalled`, `approvalRequired`, `unreachableOrUntrusted`, `notResponding`, `incompatible`, `unavailable`, `paused`, `ready`, `removing`, `removalIncomplete`, `removalNeedsAttention`). `app.openedAtLogin` is `true` when macOS marked this start of the app as one by its login item, `false` when it did not, and absent when the app could not see it; see [Connect at login](#connect-at-login). `status` reports the app's last reading of the helper; it does not ask the helper again. `status --refresh` (with or without `--json`) first has the app read the helper again, through the same single read the window and `helper install` use (a read already under way is joined, not repeated), and then answers; `--json` then also gives `app.helperFresh: true` and, when that read found the helper ready, `app.helperLeases`, the number of leases the helper holds (absent, never `0`, in any other case). It only reads: it never registers, installs or removes the helper, in any state. A read that finds the helper unreachable or unavailable reports that state; a read the app cannot finish within 20 seconds makes the tool exit `75`, never report the earlier reading. An app from before `--refresh` existed answers without that read; the tool names it a different version, exit `76`. A connection also shows its DNS state in the details view's wording, and each pushed server or domain that was left out with its reason; `--json` gives them in `connection.dns` as `state` (`publicationHeld`, `notApplied`, `configured`, `failed`, `failedCleanupPending` or `cleanupPending`), `hold` (why publication is held: `notApproved`, `approvalExpired`, `approvalChanged`, `approvalUnreadable`, `namesHeld`, `neighbourNotRouted` or `ownServerUnusable`; absent otherwise), `text` and `skipped`. While the app warns that the DNS servers do not answer, `status` adds that sentence, and `connection.dns` has it as `warning`; the key is absent otherwise. The profile's state and the exit status stay the same. See [A VPN that stops passing data](#a-vpn-that-stops-passing-data). The rest is the helper's last report for the current attempt, absent before the first one. Route reports are not part of `status` yet.

While an automatic reconnect is waiting or running, `status` adds a line such as "Reconnecting, try 2 of 5, in 5 s", and `--json` gives the profile a `reconnect` object: `try`, `limit`, `secondsToNext` (absent while the try runs, `0` when it is due) and `text`. A script that finds a profile `failed` can check for `reconnect` to tell whether the app will try again by itself. When automatic reconnect stopped, `reconnect` is absent and `reconnectStopped` gives the reason in the app's words. Both are absent otherwise.

`logs` prints what the details view shows: at most the last 16 redacted lines of the current attempt, which clear when it ends. `--follow` marks when an attempt ends and a new one starts, lines that arrived faster than the app retains them, and updates dropped because the terminal fell behind. It runs until Ctrl-C or until the app quits, which ends it with status `0`; a connection that drops without the app ending the follow (for example a crash) exits `76`. Lines produced in the app are followed exactly. Helper lines reach the app only as a polled window of the helper's last 16 lines. The helper also sends how many lines it has had, so between two polls every new line is shown, or counted among the ones not retained (up to a billion lines in one attempt; after that it sends no number). The last lines of an attempt that you end yourself can still be missing: the app stops following when it starts to disconnect. Without that number, following helper lines is best-effort: the tool says "some helper lines may be missing" when the window moved past everything already printed, but a repeated identical helper line that leaves the window unchanged is not shown, and repeated text can hide lines that arrived between two polls.

A profile name that more than one profile shares is refused with their IDs; use an ID instead.

`connect` and `disconnect` do exactly what Connect, Disconnect and Cancel on the profile's page do, with the same checks: if the page would not offer Connect, `connect` says why in the app's words and starts nothing. A `connect` replaces an automatic reconnect that is waiting. Both print each state of the attempt they act on and wait until it is final; Ctrl-C stops the waiting, never the attempt. When the attempt needs a password, a sign-in answer or Keychain access, the tool says so once per request ("needs input in the app") and the answer is given in the app's own prompt: open Zeo VPN Bar and select the profile. The tool never reads or prints a secret. `--json` prints only the final result. A second `connect` while an attempt runs is refused; a `disconnect` aimed at an attempt that has since been replaced is refused rather than ending the newer one. A plain `disconnect` also cancels an automatic reconnect that is waiting and says so; the profile has already failed by then, so the exit status is still `2`. A `disconnect` (or Disconnect in the app) that comes right after a `connect`, before its attempt exists, stops that connect: no attempt starts, and the waiting `connect` ends refused, exit `5`, with "The connection was cancelled before it started." An automatic reconnect is a new attempt: a `connect` that is waiting reports only its own attempt's result.

Exit statuses for `connect` and `disconnect`: `0` the requested state was reached (connected, or disconnected); `2` the attempt failed, including a cancel from the app; `3` cleanup is still owed; `4` a `connect` ended disconnected without connecting; `5` the app did not start the action, including a connect that was stopped before its attempt existed; `6` the profile was deleted in the app while waiting; `7` (`disconnect --attempt` only) that attempt is not the profile's current one. If the app quits first the tool exits `75`.

Scripts that must act only on their own attempt use attempt tokens. `connect --json-lines` prints one JSON object per line: first `{"attempt":TOKEN,"event":"accepted"}`, the token of the attempt this connect asked the app to start; then one `state` line per state, whose `attempt` is set only on states of that attempt; then one `result` line with `result` and `attempt`. The token alone does not mean the attempt started: a connect the app refuses still names the attempt it would have started. The attempt has started once a `state` line carries the token, or the result's `outcome` is `reached`. Exit statuses are those of `connect`. `disconnect --attempt TOKEN PROFILE` acts only while that attempt is the profile's current one; otherwise nothing changes and the tool exits `7`. `quit --expect-attempt TOKEN` quits only while that attempt is the only one in the app and waits for a sign-in answer from the gateway (not for a password or Keychain access), with every other profile disconnected or failed, no cleanup owed and no deletion under way. The app checks everything again when it commits to the quit, so an attempt that moved on in the meantime is refused too. Otherwise the app keeps running and the tool exits `7`, or `5` when another quit or a helper removal is under way; `--json` then prints `outcome` `refused`, `reason` (`staleAttempt` or `busy`) and `message`. Only the app's explicit acceptance is a success: if the app closes the connection or answers that the request timed out without one, or no answer comes in time, the tool exits `75` with `outcome` `unconfirmed` at once, even if the app then exits, since another quit may have won and the attempt check may never have applied. A request the app stopped waiting for before it committed gets no quit; one it stopped waiting for during the commit can still quit the app, which is why the tool reports it as unconfirmed rather than refused. The check of the other profiles comes just before the commit, so a deletion or cleanup retry that one of them begins in between does not stop the quit; it starts no connection and resumes at the next launch. An app from before these options existed is named as a different version, exit `76`.

`profile add` creates one OpenConnect profile exactly as the editor's Save does, with the same checks and messages. It takes only settings that are not secret: the name (the one operand), `--protocol anyconnect|globalprotect` (required), `--gp-entry portal|gateway` (GlobalProtect), `--group` (AnyConnect authentication group), `--username`, `--endpoint HOST[:PORT]` (repeat for failover, in order; the port defaults to 443; write an IPv6 address in brackets, `[2001:db8::1]:443`) and `--pin` (repeat for up to 4 server public-key pins). Each option takes its value as the next argument, and a value that starts with a dash is refused, so a forgotten value never swallows the next option. Passwords, certificate passphrases and client certificates are never accepted here: add them in the app, which asks for the password at the first connect. The new profile is Disconnected. The command prints its name and ID (`--json` prints `id`, `name` and `nameShared`); scripts should keep the ID. A name another profile already uses is allowed, as in the editor, and the tool warns that name selectors for it are now ambiguous. `profile add` and `profile rename` are the only commands that change saved data.

Exit statuses for `profile add`: `0` created; `64` wrong command line, or a value longer than 1024 bytes, more than 32 endpoints or 8 pins, or a request over 64 KiB (nothing is sent); `65` a value failed the editor's checks (each one is listed in the editor's wording; `--json` prints one object with `fieldErrors`); `5` the app will not create a profile now (profile storage is unavailable, cleanup records need recovery, or the profile limit is reached); `73` the app could not save the profile; `75` the app is busy, still loading, or did not answer in time; `76` a different app version, or an unreadable answer. After `73`, `75` or `76` the profile may or may not exist: check `zeovpn status` for it before trying again, since a retry could create a second one.

`profile show PROFILE` prints one profile's settings that are not secret, in `profile add`'s terms: ID, name, protocol (`anyconnect`, `globalprotect`, or `not configured`), GlobalProtect entry, group, username, each endpoint in order and each server pin. The profile is selected by exact display name or ID, as with `connect`. It never prints a password, passphrase or certificate, and does not say whether a password is saved. `--json` prints one object (`id`, `name`, `engineProtocol`, `gpEntry`, `authGroup`, `username`, `endpoints`, `serverPins`; absent settings are left out). It changes nothing. Exit statuses: `0` shown; `65` no profile has that name or ID, or the name is shared (the IDs are listed); `76` a different app version, or an unreadable answer; plus `69`, `71`, `75` and `77` as below.

`profile rename PROFILE NEW-NAME` changes a profile's name and nothing else: the ID, servers, pins, certificate, saved passwords, the reconnect option and a chosen menu bar letter stay. The profile is selected by exact display name or ID, as with `connect`; the new name follows the editor's rules, and spaces at both ends are removed. Write `--` before a name that starts with a dash. It also works while the profile is connected, and the connection goes on. As with Save in the editor, an automatic reconnect that is waiting for its next try is stopped, and a profile without a chosen menu bar letter gets its letter from the new name, which can also change the letter of another such profile. The command prints the new name and the ID (`--json` prints `id`, `name` and `nameShared`). A name another profile already uses is allowed, with the same warning as for `profile add`.

Exit statuses for `profile rename`: `0` renamed; `64` wrong command line, or a new name that is empty or longer than 1024 bytes (nothing is sent); `65` no profile has that name or ID, the name is shared (the IDs are listed), or the new name breaks a rule (`--json` prints one object with `fieldErrors`); `5` the app will not rename it now: the profile is open in the editor (close the editor, also when nothing was changed in it), profile storage is unavailable, or cleanup records need recovery; `73` the app could not save the name; `75` the app is busy, still loading, or did not answer in time; `76` a different app version, or an unreadable answer; plus `69`, `71` and `77` as below. After `71`, `73`, `75` or `76` the message says when the name may have changed: look the profile up by its ID in `zeovpn status` before trying again.

`helper install` does exactly what the Helper page's Install Helper does: it registers the helper (joining a registration the window or another command already started, so it registers once) and then waits until the helper answers as ready. When macOS needs approval, the tool says once, on standard error, to approve Zeo VPN Bar in System Settings > General > Login Items & Extensions, and keeps waiting; with `--no-wait` it stops there instead, exit `4`, so an unattended script can ask a person once. While macOS starts an already approved helper, the helper can briefly read as unreachable or unavailable, also when the command arrives; that is still waiting, also with `--no-wait`, and nothing is registered again. A registered helper that keeps failing that way for 60 seconds (at least two failed reads, at least 5 seconds apart, the last at or after the 60 seconds) is not starting: the app then reports it as not responding (`notResponding`). If the helper was already registered when the command arrived, install ends at once, refused, with the manual restart (see [Troubleshooting](troubleshooting.md#the-helper-is-not-responding)); a command that registers the helper, or waits on its approval, keeps waiting up to its timeout instead, since a freshly registered helper can be slow to start. With the helper already ready it exits `0` at once and registers nothing. A helper installed again after a removal comes back paused, as the removal left it (Resume is always an explicit step): install then ends refused with the helper `paused` and says to run `zeovpn helper resume` (see [Troubleshooting](troubleshooting.md#the-helper-is-paused-after-it-was-installed-again)). This applies when the helper is paused as the command arrives, or becomes paused after its own registration or approval; a helper paused by a removal that started while the command waited ends it as failed. The app reads the helper again before it decides, and `--no-wait` acts only on that fresh reading, never on the first line, which is the app's last reading. `--timeout SECONDS` (default 300, from 1 to 3600) bounds the whole wait, including an answer that is still arriving when it ends; the app also ends any wait after an hour, even one stuck in a registration or a helper read. Ctrl-C stops the waiting, never a registration already submitted. Whether macOS asks for approval again after a removal, or after a rebuilt app replaces an approved one, is not measured yet (without a new approval, the helper comes back paused); the exit status tells a script which case it hit. `--json` prints one object: `outcome` (`ready`, `approvalRequired`, `refused`, `failed` or `timedOut`), `helper` (the last helper state the app read for this command; for `timedOut`, `null` when it had read none, since the first line's earlier reading may be stale) and `message`.

Exit statuses for `helper install`: `0` the helper is ready; `4` approval is needed in System Settings (`--no-wait` saw it, or the time ran out while it was pending, both on a fresh reading; `outcome` is `approvalRequired` or `timedOut`); `5` the app will not install it now (the helper was already registered and is not responding, paused by an earlier removal (run `zeovpn helper resume`), incompatible, being removed or left by an incomplete removal, or not part of this build, or macOS cannot say whether it is registered); `2` the installation failed (registration failed and the helper is not waiting for approval; the helper is incompatible; or it was removed, paused by a removal, or not approved while waiting); `75` the helper was not ready in time in any other state, the app did not answer, or it quit while waiting; plus `69`, `71`, `76` and `77` as below.

`helper remove` does exactly what the Helper page's Remove Helper (or Retry, after an incomplete removal) does: it pauses the helper, cleans up every helper lease, clears the app's lease records, and unregisters the helper, then prints how it ended. It asks for no confirmation; the command is the confirmation. It is refused while any profile is connecting, connected or disconnecting, naming them, as the window refuses it. A profile that only owes cleanup does not block it: removal runs that cleanup first. Remove Anyway, which removes the helper with lease records left, stays in the window. The app reads the helper again before it decides, so the first line printed is its last reading and the result reflects a fresh one. Ctrl-C stops the waiting, never a removal that has started; a command that ends before the app's fresh read starts nothing. `--json` prints one object: `outcome` (`removed`, `refused`, `incomplete` or `failed`), `helper` (the last helper state: `state`, `text` and, for `removalIncomplete`, the `profiles` whose records remain, absent when the records could not be read) and `message`.

Exit statuses for `helper remove`: `0` removed; `5` the app will not remove it now (Remove Helper is not offered in this state, a profile has an attempt, or another removal is running); `3` the helper finished its cleanup but lease records remain, so it stays paused (open the app to Retry or Remove Anyway); `2` the removal failed (the message says how, in the app's words); `75` the app quit before the removal finished; plus `69`, `71`, `76` and `77` as below.

`helper resume` does what the Helper page's Resume Helper does: it asks a paused helper to leave the paused mode a removal left it in, so it can serve connections again. It is offered when the helper is paused, or when a removal needs attention. While a cleanup that can be retried is the likely reason for the pause, the page hides Resume Helper and offers Check Again, because the helper usually refuses to resume then; the command still asks the helper. With the helper already ready it exits `0` at once and asks nothing. The app reads the helper again before it decides, so the first line printed is its last reading. Ctrl-C stops the waiting, never a resume that has started. `--json` prints one object: `outcome` (`resumed`, `refused` or `failed`), `helper` (the last helper state) and `message`.

Exit statuses for `helper resume`: `0` resumed, or the helper was not paused; `5` the app will not resume it now (Resume Helper is not offered in this state, or a removal or another resume is running); `2` the resume failed (the helper refused it, its records need manual recovery, or the app could not reach it; the message says which, in the app's words); `75` the app quit before it answered; plus `69`, `71`, `76` and `77` as below.

`quit` does exactly what the popover's Quit does. The app answers first and then quits, so a waiting `connect`, `disconnect` or `helper` command ends with `75` and `logs --follow` ends with `0`, as with the popover's Quit. The tool then waits until the app's process has exited, which also closes its control endpoint; `--timeout SECONDS` (default 30, from 1 to 300) bounds the whole command. Ctrl-C stops the waiting, never a quit the app has accepted. A second `quit` while the app is quitting joins the first. From the moment the app accepts a quit (also the popover's Quit), it starts no new connection, from the popover or the tool: a `connect` then ends refused, exit `5`. If the app closes the connection without answering (it may already be exiting, or it accepted the request and then dropped the answer), the tool keeps waiting for the app's process to exit within the same timeout: `0` if it does, otherwise `75` with "quit not confirmed", and the app may still quit. If the answer does not arrive in time at all, the tool exits `75` and an app that accepted the request still quits; `zeovpn status` exits `69` once it has. `--json` prints one object: `outcome` (`quit`, `timedOut`, or `unconfirmed`) and, for the last two, `message`. An app from before `quit` existed is named as a different version, exit `76`.

Exit statuses for `quit`: `0` the app has exited; `75` the app did not quit in time, did not answer in time, or was busy; with `--expect-attempt`, `7` the attempt is not the only activity waiting for a sign-in answer and `5` another quit or a helper removal is under way (the app keeps running in both), and `75` also when the app ended the request without accepting it or did not answer in time; plus `69`, `71`, `76` and `77` as below.

Exit statuses: `0` success; `7` the named attempt is not the one the app has (nothing changed); `64` wrong command line; `65` no profile has that name or ID, or the name is ambiguous; `69` the app is not running; `71` a system call failed; `75` the app is busy, still loading its profiles, or did not answer in time (try again); `76` the tool and the app are different versions, or the answer could not be read; `77` the control endpoint is not private to this user.

The tool connects to a socket that only the running app creates, in a `0700` directory under the per-user Darwin directory (`getconf DARWIN_USER_DIR`). The app accepts only processes running as the same user, and so does the tool, so any process running as you can read this status and these diagnostics, can connect and disconnect saved profiles (using credentials the app already holds, which changes this Mac's network state through that profile), can create profiles (which hold no credential until you enter one in the app) and rename them, and can install the helper (which still needs your approval in System Settings the first time) and remove it without the window's confirmation, which stops connecting for every profile until the helper is installed again (never while a profile has an attempt), and can quit the app as its popover does; nothing else can. That process could already quit the app without the tool, so `quit` adds nothing to what it can do; checking the caller's code signature would not narrow this, since it could run the bundled tool. One app instance serves the endpoint at a time: a second instance, including a Development build next to an Integration build, leaves it to the first.
