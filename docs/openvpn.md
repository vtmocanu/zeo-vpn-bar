# OpenVPN: import a file and connect

**No build that you can download or make with the normal steps has this yet.** The import and the connection are only in a signed test build: [Build Zeo with your own Apple account](build-it-yourself.md), but with `ZEOVPN_OPENVPN=1` instead of `ZEOVPN_OPENVPN=0` in the build command of step 4. Such an app is for a test and not meant to be installed as in step 5. [Signing configurations](../Configurations/README.md) describes such a build. Texts and lists can still change. No part of it has been tried with a real VPN server. See [What is not proven](#what-is-not-proven).

You need the `.ovpn` file from your VPN administrator, sometimes with a few more files beside it, and your username if the VPN has one.

## Import the file

1. Choose "Import OpenVPN File…" below the list of VPNs, and choose the `.ovpn` file.
2. If the file only names its certificates or keys, Zeo asks for each of them. Choose them one by one; Zeo opens none by itself. A PKCS#12 file (often `.p12` or `.pfx`) also needs its passphrase.
3. Zeo shows what it read: the servers, the sign-in, your certificate, the networks and names, and what it does not apply. Read the warnings. Nothing is sent to the server.
4. Give the VPN a name, enter the username if Zeo asks for one, and choose Save.
5. Zeo keeps the keys in your Keychain. The file still contains them, so delete it if you do not need it.

If Zeo cannot use the file, it saves nothing and lists what is wrong, with the line or the setting, for example "Line 12, up: Zeo does not allow this option, because it could start a program or change this Mac." Do not simply delete a line that Zeo refuses, because some of them make the connection safer. Send the list to your administrator instead.

A small file that Zeo can read looks like this. It names one more file, `ca.crt`:

```text
client
dev tun
proto udp
remote vpn.example.com 1194
remote-cert-tls server
verify-x509-name vpn.example.com name
cipher AES-256-GCM
auth SHA256
auth-user-pass
ca ca.crt
```

## What Zeo does with the settings

### Accepted

| Settings | Notes |
|---|---|
| `client`, `dev tun`, `remote`, `port`, `proto`, `remote-random`, `<connection>` | Up to 16 servers, over UDP or TCP, with IPv4 |
| `ca`, `cert`, `key`, `pkcs12`, `tls-auth`, `tls-crypt`, `tls-crypt-v2` | Inside the file or as files of their own; `pkcs12` only as a file of its own |
| `remote-cert-tls server`, `remote-cert-eku`, `ns-cert-type server`, `verify-x509-name`, `peer-fingerprint` | See [How Zeo checks the server](#how-zeo-checks-the-server) |
| `auth-user-pass`, `auth-nocache`, `static-challenge` | See [Sign in](#sign-in) |
| `cipher`, `data-ciphers`, `data-ciphers-fallback`, `auth`, `tls-version-min` | AES-GCM and ChaCha20-Poly1305; `auth` with SHA1 or SHA2. Zeo never uses a TLS version below 1.2, whatever the file says |
| `route`, `route-ipv6`, `dhcp-option` with `DNS`, `DOMAIN` or `DOMAIN-SEARCH` | Up to 64 networks |
| `keepalive`, `ping`, `ping-restart`, `reneg-sec`, `tun-mtu`, `mssfix` | |

### Accepted with a warning

- **AES-CBC**, if the file names nothing newer or keeps it for old servers. It is old, but not broken.
- **Compression** (`comp-lzo` and `compress`, except `compress stub-v2`, which compresses nothing and gives no warning). Zeo does not compress what it sends, but can read what the server compressed.
- **No word on how to recognise the server.** Zeo then demands a certificate that is marked as a server's.
- **No `ca` in the OpenVPN file.** If the PKCS#12 file contains authorities, Zeo uses those and names them.

Save accepts these warnings. For old settings, ask your administrator to update the server.

### Left out

The window lists these, and the import goes on:

- **Not applied:** sending all traffic through the VPN (`redirect-gateway`, or a very wide route), `block-outside-dns`, `register-dns`, and a username and password written into the file.
- **Not needed:** settings such as `nobind`, `persist-key`, `persist-tun`, `resolv-retry` or `verb`.

### Refused

One of these refuses the whole file:

- options that can start a program or change this Mac, such as `up`, `down`, `script-security`, `plugin`, `setenv` or `management`
- broken or missing encryption: `BF-CBC`, DES or `none` in `cipher` or `data-ciphers-fallback`, a `data-ciphers` list without any cipher that Zeo uses, and `auth` with MD5 or `none`; next to a cipher that Zeo uses, the other names in the list are left out
- a certificate with an RSA key under 2048 bits, or one signed with MD5 or SHA-1; the signature does not count if the certificate names itself as its issuer, as a root authority does
- a security check that Zeo cannot make, such as `crl-verify` or `tls-cipher`: without it the VPN would be less safe than its administrator wanted
- `dev tap`, `secret` (static-key mode), `fragment`, HTTP and SOCKS proxies, and servers with an IPv6 address
- more than one certificate in `cert`, or a PKCS#12 file with further certificates that are neither signed by themselves nor among the authorities that Zeo uses for the server; without a `ca` and a fingerprint in the OpenVPN file, all of them are such authorities
- every setting that Zeo does not know, unless the file marks it as optional with `setenv opt`

## How Zeo checks the server

Zeo is written to connect only if the server's certificate passes the checks from the file. There are two ways:

- **By an authority** (`ca`). The server's certificate must come from the authority in the file and be marked as a server's. With `verify-x509-name` its name must also fit: the whole subject, the name alone, or the beginning of the name, as the file says. Zeo does not compare the certificate with the address in `remote` by itself.
- **By a fingerprint** (`peer-fingerprint`). Only a server with one of these certificates is accepted. If the file also asks for a certificate that is marked as a server's, both must be right. A file cannot have both a fingerprint and `ca` or `verify-x509-name`.

There is no "connect anyway". If the check fails, ask your administrator for a new file. If the file has a `ca` but no name, Zeo accepts any server certificate from that authority. That is common when a company has an authority of its own; `verify-x509-name` makes the check stricter.

## Sign in

This is how the sign-in is written; it has not been confirmed with a server yet. What Zeo asks for comes from the file, and it asks before it connects:

- a **certificate** needs nothing, or the passphrase of its key
- a **password** goes with the username you entered at the import
- a **code**, if the file announces one, is asked for together with the password

You can have the password and the passphrase remembered. Codes are never saved. Some servers ask for a code only after the password; Zeo then ends that connection, shows the question and connects again with your answer. For the details and limits, see [Connecting with OpenVPN](usage.md#connecting-with-openvpn).

## What goes through the VPN

**Only the VPN's own networks.** These are the networks in the file, the ones the server names, and routes you add. Zeo takes only those that pass its checks. Everything else, such as normal web pages, does not go through this VPN: macOS sends it over your usual connection, or over another VPN that has a route for it.

Many servers want to carry all traffic. Zeo then uses only the narrower routes, if there are any and they pass its checks, and says: "This server wants to carry all your traffic. Zeo does not do that yet." If the server wants only IPv4 or only IPv6, the message names it, for example "all your IPv4 traffic". If you rely on such a VPN to protect all your traffic, for example in a public Wi-Fi, do not use Zeo for it.

Zeo uses the VPN's DNS servers for its names, such as `intranet.example.com`, only after you approve them once. The approval lets Zeo try; it does not promise that a name works. See "Your own routes, names and DNS servers" under [Connecting with OpenVPN](usage.md#connecting-with-openvpn).

## When the connection drops

This is how it is written; it has not been tried with the app.

- **A short drop.** The VPN shows "Reconnecting…", and Zeo connects again by itself, to the same server at the same address. Often you need not do anything, but the server can ask for a new sign-in; see the next point.
- **The server wants a new password or code.** Zeo never sends a code twice. The connection ends with "The gateway rejected the VPN session." Choose Connect and sign in again.
- **It does not come back in time.** The connection ends, and the VPN's page says why. If you want Zeo to start a new connection then, turn on "Start a new connection automatically if this one ends" in the VPN's editor. It is off at first. See [Automatic reconnect](usage.md#automatic-reconnect) for when it tries and when it stops. A VPN that asks for a code still needs you.
- **The server ended it, it was unused for too long, or the VPN's network settings changed.** Zeo ends the connection and says so. After changed settings, the automatic reconnect tries again if it is on; in the other two cases it does not.

## If it does not work

While you import:

| What you see | What to do |
|---|---|
| "Zeo cannot use this file. Nothing was saved." | Send the lines below it to your administrator |
| "The profile could not be saved." | Choose the file again. If the text says that a part may still be on this Mac, Zeo tries to remove it later |
| "Zeo cannot tell whether the profile was saved." | Quit and reopen Zeo, then look for the VPN in the list |

On the VPN's page, before it connects:

| What you see | What to do |
|---|---|
| "OpenVPN engine not installed" | This build cannot connect an OpenVPN profile. A normal build also has no "Import OpenVPN File…" |
| "The settings of this profile are missing", or they are damaged | Import a new file |
| "The key of this profile is not in the Keychain, or it belongs to other settings." | Import a new file. This can happen after you restored a deleted VPN from the backup |
| "The servers of this profile are not the ones of the imported file." | Use the imported servers, or import a new file |
| "A newer Zeo saved this profile." | Update Zeo |

After Connect:

| What you see | What to do |
|---|---|
| "Sign-in rejected" | Check the username on the VPN's page, and the password or code |
| "The passphrase does not open the private key of this profile." | Enter it again. If it was saved, replace the saved one |
| "The client certificate of this profile was not accepted." | Ask your administrator for a new file. The certificate may have expired |
| "The server's certificate is not one that this profile accepts" | Do not work around it. Ask your administrator whether the server has changed, and for a new file |
| "The server did not answer." | Check your network first. A wrong TLS key looks the same, so ask whether you have the newest file |
| "The name of the server could not be looked up in time." | Check your network, then try again |
| "The gateway could not be reached." | Check your network, and the servers on the VPN's page |
| "Zeo could not use the imported settings or keys of this profile." | Try again. If it happens again, import the file again |
| "The server answered, but no connection came about." | Try again, then ask your administrator |
| "The connection was not ready in time." | Try again. With many servers in the file, the limit of 60 seconds can end the attempt before the last one was tried |
| "The server is too old for a safe connection." | Ask your administrator to update the server |
| "The server and this profile have no common encryption.", or the server demands compression | Ask your administrator for a new file |
| "The installed helper cannot run this kind of VPN." | [Remove the helper](build-it-yourself.md#remove-the-helper) and install it again with this version of Zeo |
| "A key of this profile could not be read, because the Keychain is locked." | Unlock this Mac, then try again |

While it is connected:

| What you see | What to do |
|---|---|
| "This server wants to carry all your traffic. Zeo does not do that yet.", also with "IPv4 traffic" or "IPv6 traffic" | See [What goes through the VPN](#what-goes-through-the-vpn) |
| "This server sends a very wide route. Zeo does not use it yet." | The same, but it is not clear that the server wants all traffic |
| "A route of the server could not be read." | One of the VPN's networks may not work. Tell your administrator |
| "This server asks to block IPv4, IPv6 or DNS outside the VPN. Zeo does not do that." | Do not use Zeo for this VPN if you must keep that rule. Ask your administrator |
| Connected, but nothing loads, perhaps with a reconnect every few minutes | The server may be an old one that uses another encryption than your file says, without telling Zeo. Ask your administrator which cipher the server uses, and for a file that names it |
| Connected, but a name does not open | Look at the VPN's page: its names may still wait for your approval |

A new file from your administrator goes into the same VPN with "Import New File…" on its page. The VPN keeps its name. If the new file still asks for a username, Zeo fills in the old one, and you can change it.

## Remove the VPN

Choose Delete… on the VPN's page. Zeo ends the connection and deletes the profile, its checks, and its keys and saved passwords in your Keychain. If a step fails, the VPN stays in the list under Pending deletion, and parts of it can still be on this Mac until that is finished.

- The servers, the certificates and the username, but no key and no password, can stay in a file on this Mac. Zeo removes it at a start, once the deletion is finished and the backup of the profiles no longer has this VPN. That can take more than one restart.
- The `.ovpn` file that you imported, and every certificate or key file that you chose with it, stay where they are. Delete them yourself if you do not need them.

## Go back to an older version of Zeo

This follows from the code and has not been tried with an installed app. The general steps are in [Going back to an older version](build-it-yourself.md#going-back-to-an-older-version); disconnect and remove the helper with the newer version first.

- First look at the settings of every VPN, not only this one. If one has a setting that the older version cannot read, such as a switch for the VPN's own routes or names that is off, that version may list none of your VPNs. The general steps say what to change back.
- An older version without OpenVPN then lists the VPN, but cannot connect it: "OpenVPN engine not installed". Its settings and keys stay on this Mac for the newer version.
- Do not change the servers of the VPN there. The newer version would then say that they are not the ones of the file, and offer to use the imported ones.
- If you delete the VPN there, its keys are deleted too. The file with its servers, certificates and username stays at least until a newer version starts; see [Remove the VPN](#remove-the-vpn).

## What is not proven

- No real OpenVPN server has been tried, and the app itself has never connected with OpenVPN.
- The tests of Zeo's OpenVPN program, 110 of them, passed on 1 January 2027. Many use a test server on the same Mac. They cover the certificate, a wrong server, old encryption, the password, codes, a question after the password, reconnects and the renewal of keys. What was changed after that run has not been tested yet.
- The app's part of the VPN's names passed with stand-ins for the server and for macOS, not with a real one.
- The messages on this page were compared with the source of the app, not seen on a screen.
- Not tried either: sleep, a change of network, a long session, another VPN beside it, the clean-up after a crash, and going back to an older version.
