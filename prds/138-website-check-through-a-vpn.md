# PRD #138: Website Answers Through a VPN

- **Issue:** [#138](https://github.com/vtmocanu/zeo-vpn-bar/issues/138)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** In progress. The app side of the way through the tunnel is written with unit tests; no check uses it. None of the four proofs has been made. It was the second milestone of [PRD #133](133-website-check.md) until 2026-12-31.
- **Depends on:** PRD #133 (the kind of check, for this Mac) and PRD #53 (a VPN's own checks). The root test of PRD #53 passed on 2026-12-31.

## Problem

The check "Website answers" of PRD #133 works for this Mac only. A page that only a VPN reaches fails while that VPN is off, and its name is asked of the network the Mac is on.

## Outcome

The same kind of check on a VPN's Checks tab.

Acceptance example (number 6 of PRD #133): the name is asked only of the resolver that the check names, and every packet of the check leaves through that VPN's tunnel. While the VPN is down the check is skipped.

## Decisions

What counts as pass, the request, what is read and shown, certificates, what can be typed, limits, schedule and storage are those of PRD #133. Only the way through the tunnel is added here.

## What must be proven first

The rule of PRD #53 holds without exception: only through that VPN's tunnel, the name asked only of the resolver that the check names, otherwise skipped. The existing checks bind plain sockets to the tunnel. TLS on this Mac comes with Network.framework, which chooses its interface in another way. Four things must be proven before this kind of check is built, on a live tunnel, with captures on that tunnel, on a second VPN and on the physical interface, and with a positive control that shows that each capture sees traffic:

1. A connection can be required to use exactly this tunnel interface, also when it has only split routes. An address that can be reached only outside the tunnel is not reached.
2. It connects to a numeric address that was checked before, while TLS and the request use the typed name.
3. No other traffic leaves: no lookup by the system, and none while the certificate is checked.
4. The end of the tunnel's period closes the connection at once. Shown by breaking the tunnel and making a new one, with the same interface name, while the connection, TLS or the certificate check is pending: no late result, and no new data in any packet. After the end of the period Zeo writes nothing more and closes the connection at once. Until it is closed, macOS may still repeat or acknowledge what was sent before, and closing may send a reset. After that it may only answer a late packet of the server with a reset. All of that belongs to the old connection and stays in the tunnel that the connection is bound to.

If one of them fails, VPNs do not get this kind of check, and the form says why. It never falls back to another path.

## Testing decisions

- The four proofs as root cases, with the captures and the control named above.
- The tests of PRD #133 for the request, the answer and the certificates count for this check too.

## Out of scope

- What PRD #133 leaves out.
- A proxy, and a check that goes through more than one VPN.

## Milestones

### M1: The four proofs

Blocked by: none. They need no part of the check for this Mac.

- The proofs, recorded with method, build and macOS version. Or this PRD closed, with the reason in the form.

### M2: A VPN's Checks tab

Blocked by: M1, PRD #133's check for this Mac, and the root test of PRD #53 (passed on 2026-12-31).

- The kind on the Checks tab. The acceptance example. `docs/usage.md` updated.

## Decision Log

- **Its own PRD** (2026-12-31). PRD #133 can be finished without the proofs.
- **TLS through a socket of the app** (2027-01-01). Network.framework cannot take over a socket that is already bound to the tunnel. So the app makes the bound connection itself, and Apple's TLS reaches it through a private Unix socket that takes one connection of this app. No port is opened, and the certificate is checked against the typed name as for this Mac. The four proofs decide whether this is used.
- **Proxies** (2027-01-01). Tried with a small program on one Mac (macOS 27.2), with an HTTP and a SOCKS proxy set on the connection itself. Over the private socket neither proxy was contacted: not while the socket answered, and not within five seconds when nobody listened there. As a control, a direct connection with the same proxies, and without the wish to avoid them, contacted each one. Not tried: a proxy in the network settings of macOS, and a proxy script. For both, Zeo relies on its own guard: it asks macOS how a connection was made, and if a proxy was used, or macOS does not say, it sends no HTTP request over that connection. What macOS itself would have told such a proxy before that, such as the typed name, is not known.
- **Another program of the same user** (2027-01-01). It could put its own socket in place of the app's, and would then see the server's name in the start of TLS, if a name was typed. It gets no request: TLS needs a trusted certificate for what was typed, and Zeo sends the request only after its own relay has confirmed the connection. A limit that is accepted: such a program can read the same name in the file with the checks. With `http`, too, nothing is sent before that.
- **This Mac first.** Keeping TLS and the certificate check inside one tunnel is not proven yet.
