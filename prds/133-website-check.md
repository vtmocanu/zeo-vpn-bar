# PRD #133: Website Answers

- **Issue:** [#133](https://github.com/vtmocanu/zeo-vpn-bar/issues/133)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** In progress. M1 is built but not merged: it waits for the interface of PRD #53. M2 has no code.
- **Depends on:** PRD #48 (merged) and PRD #53 (its interface is not merged yet).

## Problem

"Port 443 accepts a connection" does not mean that a page works. Behind a shared front server the port answers also when the page itself is down.

## Outcome

A new kind of check, "Website answers". The user types an address; Zeo says which status the server answers with, and pass or failed.

Acceptance examples:

1. `intranet.example.com` is saved as `https://intranet.example.com/`. An answer 200 shows pass: "Answered with status 200 · 84 ms".
2. An answer 302 shows pass: "Answered with status 302, a redirect to `login.example.com` that was not followed".
3. An answer 503 shows failed: "Answered with status 503, a server error".
4. A certificate that has expired, or is for another name, shows failed: "The server's certificate is not trusted", and no request was sent.
5. A server that accepts the connection and then says nothing shows failed with "timed out" at the check's own limit.
6. For a VPN (M2): the name is asked only of the resolver that the check names, and every packet of the check leaves through that VPN's tunnel. While the VPN is down the check is skipped.

## Decisions

- **What counts as pass.** Status 200 to 399, "Success or redirect", which is the default. "Success" takes 200 to 299 only. With "No expectation" the status is shown without pass or failed. A redirect to a sign-in page passes the default, so the form says: "A redirect counts as an answer. It is not followed."
- **What a pass says.** The server answered with that status at that moment. It does not say that the page's content is right, or that the place a redirect leads to works. The result and the help say only the first.
- **One request.** `GET` for the typed path, over HTTP/1.1, with `Connection: close`. Not `HEAD`, which some servers refuse. No second request, no retry, no redirect.
- **Little is read.** Only up to the end of the final answer's header. The body is not read. At most 16 KiB in all, and at most 4 interim answers (100 to 199, but not 101, because the check never asks to switch protocols) before the final one, each read to the end of its header; anything beyond, or anything that is not an HTTP answer, is "not a valid answer".
- **No text of the server is shown or kept, with one exception.** The number and the app's own words, and for a redirect the host it leads to, never the path or anything after it. Only 301, 302, 303, 307 and 308 are called a redirect; any other status from 300 to 399 is shown as its number alone. The target is worked out from the one `Location` line and the address that was asked, without any traffic. It is named only if it is `http` or `https` and its host passes the rules for a typed host name. If the line is missing, appears twice, or leads to anything else, the result says "a redirect that was not followed" and names no target. It is kept only as long as the result.
- **HTTPS by default.** Without a scheme the address becomes `https`. `http` is used only if it is typed, and the form then says that the request is not encrypted. TLS 1.2 is the lowest version.
- **Certificates.** Checked against this Mac's own trust settings and the typed name. A failure is an outcome of its own. There is no "continue anyway". The trust evaluation is told, before it runs, to fetch nothing: neither missing certificates nor revocation data, which macOS controls with two separate settings. Otherwise there would be other traffic, and for a VPN it would leave outside the tunnel. After a failure no request is sent. A server that does not send its whole chain can therefore fail here and still work in a browser; the help says so.
- **Nothing of the user goes along.** No cookies, no saved passwords, no single sign-on, no client certificate (the app itself answers a server that asks for one with none; it is not shown that macOS never looks into a keychain before that), no answer to a request for a password (401 is just a status, and fails). The request holds the host, the path, and a fixed neutral `User-Agent` without version or system.
- **No proxy.** The check connects directly and sends nothing through a proxy. macOS lets a program prefer a direct connection, not insist on one: if the direct way fails, the system may contact a proxy that is set on this Mac, which then learns the server's address, port and, with `https`, its name. The check asks how each connection was made before it sends the request, and counts one through a proxy as not connected. So on a network that needs a proxy it fails where a browser works. The form's sentence about where the traffic goes says "directly", and that macOS may contact a proxy if that fails.
- **What can be typed.** At most 1024 bytes. A user name or password, a query (`?`) and a fragment (`#`) are refused with a reason: the checks file is not a place for secrets, and a query can hold one. Control characters and spaces are refused. The request is built from the checked host, port and path, never from the typed text, and a port that is not the usual one is also in its `Host` line. Host and port follow the rules of the existing connection check. Every address the name leads to is judged by the same rule as a typed one.
- **Time.** The existing limits of 1, 3 or 10 seconds, for all of it: lookup, connection, TLS and answer. Up to 8 addresses are tried, in order, until one accepts the connection; after that there is no change to another address.
- **It belongs to this Mac.** People will type a page that only a VPN reaches. The check then fails while that VPN is off, can notify, and asks the network the Mac is on for the name. The form and the guide say so. A check that knows its VPN is M2.
- **A changed checks file.** A program of the same user can write the checks file, and so make Zeo ask for any page, also on this Mac or its local network, every minute, with Zeo's own permission for the local network. The answer goes only to Zeo's window. Accepted: such a program can send the request itself.
- **Schedule, limits, notifications.** As for every other check, so a new one starts with every minute. A page that is asked every minute can show up in that server's log; the form does not warn about it.
- **Storage.** The checks file is version 5 only while such a check exists, so an older version of the app refuses it and leaves it alone.

## How

- One small client on Network.framework for this Mac and for a VPN: a connection with TLS, the request, the answer's header. Not `URLSession`: cookies, stored credentials, proxies and redirects would each have to be switched off, and it cannot be told to use one tunnel interface.
- The parser of the status line and the header is pure, with fixed limits, and is tested with broken input.
- `CheckRunner` stays as it is: the same places, deadlines, cancelling and skipping.

## A VPN's own website checks (M2)

The rule of PRD #53 holds without exception: only through that VPN's tunnel, the name asked only of the resolver that the check names, otherwise skipped. The existing checks bind plain sockets to the tunnel. TLS on this Mac comes with Network.framework, which chooses its interface in another way. Four things must be proven before M2 is built, on a live tunnel, with captures on that tunnel, on a second VPN and on the physical interface, and with a positive control that shows that each capture sees traffic:

1. A connection can be required to use exactly this tunnel interface, also when it has only split routes. An address that can be reached only outside the tunnel is not reached.
2. It connects to a numeric address that was checked before, while TLS and the request use the typed name.
3. No other traffic leaves: no lookup by the system, and none while the certificate is checked.
4. The end of the tunnel's period closes the connection at once. Shown by breaking the tunnel and making a new one, with the same interface name, while the connection, TLS or the certificate check is pending: neither a late packet nor a late result.

If one of them fails, VPNs do not get this kind of check, and the form says why. It never falls back to another path.

## Testing decisions

- A local server in the tests: each status class, redirect, silence, slow answer, endless header, interim answers, garbage, a closed connection.
- TLS with test certificates: trusted, expired, wrong name, unknown issuer, incomplete chain. The certificates name a local server for the missing issuer and one for revocation; neither may be contacted, with certificates that macOS has not seen before. The test's own issuer is handed to the check in the test; nothing is added to a keychain.
- The bytes of the request are compared whole: nothing but what this text lists. The connection prefers the direct way, and one that goes through a proxy anyway ends before the request is sent.
- A redirect to a second local server leaves that server without a connection.
- The file: version 5 only with such a check; an older version refuses it and leaves it alone.

## Out of scope

- Reading or comparing the page's text, following redirects, signing in, other methods than `GET`, own headers, an exact status as the expectation, ping.

## Milestones

### M1: This Mac

Blocked by: PRD #53's interface.

- The kind, its form, client, results, storage and documentation. Examples 1 to 5.

### M2: A VPN

Blocked by: M1, the four proofs above, and the root test of PRD #53.

- The same kind on a VPN's Checks tab. Example 6.

Until M2, the Checks tab does not offer the kind, and the help says that website checks are for this Mac only.

## Decision Log

- **This Mac first.** Keeping TLS and the certificate check inside one tunnel is not proven yet.
- **A redirect passes by default.** Many internal pages answer with a redirect to their sign-in page, and that shows that they work.
