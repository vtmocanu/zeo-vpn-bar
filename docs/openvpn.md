# OpenVPN: import a file and connect

**No build that you can download or make with the normal steps has this yet.** The import and the connection are only in a signed test build: [Build Zeo with your own Apple account](build-it-yourself.md), with `ZEOVPN_ROUTE_SLICE=1 ZEOVPN_OPENVPN=1` added to its build command. [Signing configurations](../Configurations/README.md) describes such a build. Texts and lists can still change. No part of it has been tried with a real VPN server. See [What is not proven](#what-is-not-proven).

You need the `.ovpn` file from your VPN administrator, sometimes with a few more files beside it, and your username if the VPN has one.

## Import the file

1. Choose "Import OpenVPN File…" below the list of VPNs, and choose the `.ovpn` file.
2. If the file only names its certificates or keys, Zeo asks for each of them. Choose them one by one; Zeo opens none by itself. A PKCS#12 file (often `.p12` or `.pfx`) also needs its passphrase.
3. Zeo shows what it read: the servers, the sign-in, your certificate, the networks and names, and what it does not apply. Read the warnings. Nothing is sent to the server.
4. Give the VPN a name, enter the username if Zeo asks for one, and choose Save.
5. Zeo keeps the keys in your Keychain. The file still contains them, so delete it if you do not need it.

If Zeo cannot use the file, it saves nothing and lists what is wrong, with the line. Do not simply delete a line that Zeo refuses, because some of them make the connection safer. Send the list to your administrator instead.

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

Many servers want to carry all traffic. Zeo then uses only the narrower routes, if there are any and they pass its checks, and says: "This server wants to carry all your traffic. Zeo does not do that yet." If you rely on such a VPN to protect all your traffic, for example in a public Wi-Fi, do not use Zeo for it.

Zeo uses the VPN's DNS servers for its names, such as `intranet.example.com`, only after you approve them once. The approval lets Zeo try; it does not promise that a name works. See "Your own routes, names and DNS servers" under [Connecting with OpenVPN](usage.md#connecting-with-openvpn).

## If it does not work

| What you see | What to do |
|---|---|
| "OpenVPN engine not installed" | This build has the import, but not the engine. The VPN cannot connect in it |
| A list of refused lines | Send the lines to your administrator |
| "The server is too old for a safe connection." | Ask your administrator to update the server |
| "The server did not answer." | Check your network first. A wrong TLS key looks the same, so ask whether you have the newest file |
| "The server's certificate is not one that this profile accepts" | Do not work around it. Ask your administrator whether the server has changed, and for a new file |
| Connected, but a name does not open | Look at the VPN's page: its names may still wait for your approval |

A new file from your administrator goes into the same VPN with "Import New File…" on its page.

## What is not proven

- No real OpenVPN server has been tried, and the app itself has never connected with OpenVPN.
- Parts ran against a test server on the same Mac. The last of these runs still had failing tests; they were corrected, but have not run again.
- These parts have not run at all: the password, codes, a question after the password, several servers, reconnects, the renewal of keys and the VPN's names.
- Not tried either: sleep, a change of network, a long session, another VPN beside it, and the clean-up after a crash.
