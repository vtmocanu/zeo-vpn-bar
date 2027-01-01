# Local signed live helper verification

This maintainer lane builds the ordinary app with live XPC compiled in. It
reuses Integration signing settings; the default Integration scheme still
builds the non-daemon fixture. No signing identity, Team ID, credentials or
host-specific configuration belongs in a commit.

On 2026-10-07, the local Apple Development signed, non-quarantined app at
`cc4d3d4` recorded its daemon registration on macOS 26.7. Registration threw
while approval was required; administrator approval in Login Items then let
launchd start the daemon. No notarization rejection occurred in that local run.
The SDK states that LaunchDaemon apps must be notarized; this bounded local
measurement did not enforce that statement. It does not establish Gatekeeper
acceptance of distributed apps.
The app then showed ready with zero leases: negotiation and health passed with
bilateral code requirements. Its Data Protection Keychain read/query path ran
without `-34018` and without a provisioning profile before a live connection.
That does not prove retrieval of an existing saved value or Keychain writes.
[Apple TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)
documents provisioning-authorized access groups; Remember was not exercised.

One AnyConnect client-certificate profile connected from the app. Its `utun256`
was up and point-to-point, with the pushed MTU and a `/32` address; the runner
used reserved UID 34000 under the root helper. After user disconnect, no `utun`
at 256 or above and no runner remained. Concurrent GlobalProtect plus AnyConnect
was deferred by the user. Keychain save, negative/dedicated-account controls,
macOS 14 and distribution acceptance are not established by this run.

## Concurrent signed-app result (2026-10-15)

On macOS 26.7, Apple Development build
`947be7cd6893cd31cb56fa90e0f769696985175c`, run `live-20261015-03`, passed
`app:build-live` and separate `app:verify-live`. The old helper was removed
through the app before replacement; launchd confirmed it was absent and the app
was quit. The installed replacement matched the frozen bundle and passed strict
signature verification. After registration, the UI showed paused; the user
selected Resume Helper and reported ready. The approval-required/Check Again
and banner transitions were not captured in this run.

The user connected GlobalProtect and then an AnyConnect client-certificate
profile from the app. Both runners were direct children of the helper, using
reserved UIDs 34000 and 34001, with separate UP/RUNNING interfaces `utun256`
(MTU 1326) and `utun257` (MTU 1303), each with an IPv4 address. Disconnecting
GlobalProtect removed its runner and interface while the certificate profile
retained the same runner PID and active interface. Disconnecting the certificate
profile left no runner and no interface numbered 256 or above. The helper kept
the same PID throughout, with no recorded exit.

This establishes concurrent tunnel lifecycle and sequential independent teardown,
not internal DNS/routes or application reachability, reverse disconnect order,
successful credential persistence, Forget or locked-Keychain behavior. Dedicated-account negative controls,
macOS 14 and distribution acceptance remain unverified. The earlier October 7
concurrency deferral is historical, not the current concurrency status.

### Remember login failure and diagnostic follow-up

In build `947be7c`, the user reported that Remember login connected the tunnel
but showed "Connected, credential not saved". Retry Save left the warning,
and restarting the app prompted for login again. The failing Keychain status
was not captured, so the storage failure's root cause remains unproven.

The diagnostic follow-up preserves the latest numeric save failure status for
each affected credential slot in the current runtime attempt. Slot text uses
the existing fixed Keychain messages or numeric fallback; it adds no raw error,
query, secret, secret length or identifier. A failed Retry Save updates that
slot's status; successful retry clears it, and disconnect discards the warning
and unsaved candidate. The connection remains nonfatal and a previously saved
value remains unchanged on save failure. No Keychain backend, query, signing,
entitlement or accessibility setting changes. In-memory regression tests cover
this diagnostic path.

On 2026-10-15, the replacement diagnostic build `5823319` (run
`live-20261015-04`) passed frozen build and separate reverification, then the
installed copy matched the frozen bundle and passed strict signature
verification. After installation, the user's credential-row screenshot showed
a save failure with status `-34018` (`errSecMissingEntitlement`). This validates
the live diagnostic and establishes an entitlement failure in the persistence
path, not successful saving or Forget. The exact failing Security operation
(existence query, add or update) was not captured. The earlier read/query result
does not establish write authorization. The approved remedy is supported app-only
Integration provisioning, not a Keychain backend downgrade or trust relaxation.
A disposable universal app built with a seven-day Mac Development profile passed
signature/profile and exact three-key entitlement inspection without debug
entitlements or base-entitlement injection. It was not run and did not test
Keychain access. Repository checks also passed read-only inspection of that
existing disposable artifact. At that stage, the production signed build, launch
and successful Remember/Retry Save with persistence across relaunch remained
final acceptance steps; the probe did not establish those results.

The first production provisioning build stopped before any validation script:
Xcode rejected an Xcode-managed profile with Manual signing and an explicit
profile selector. The disposable probe had used Automatic signing, so its success
did not validate that Manual combination. The corrected app-only Automatic
contract below retains the expected-profile byte assertion. A separate read-only
check reproduced a signing-file access denial under Xcode's generated script
sandbox when only the parent directory was declared; declaring the exact file
allowed the full profile validation path to pass with identity enumeration
skipped. No signing, Keychain item access or runtime persistence was exercised
by that sandbox check. A fresh production signed build and real persistence
acceptance were still required at that stage; the later result follows.

## Provisioned login credential lifecycle (2026-10-15)

Keychain changes were merged into the routing and DNS branch at
`7782a1386079b8cf484ca752a66dabbcd182af90`. Future work uses the combined
`feature/prd-4-split-routing-and-scoped-dns` worktree, `../zeo-vpn-bar-prd-4`,
not the earlier live-helper worktree. This is not a merge to `main` or a push.

The combined source gate passed (exit 0): 1,292 tests in 153 suites, both
normally and with ThreadSanitizer, including the DNS fixture. No sanitizer
reports occurred; the existing known issue at `ConcurrencyTests.swift:191`
remained. On macOS 26.7, the real frozen Apple Development signed app at
`7782a13`, run `live-20261015-06`, passed build and separate reverification.
Gated removal of the old helper and app exit were observed before replacement.
The installed copy matched the frozen bundle (`diff -qr`), passed
`codesign --verify --deep --strict`, and launched.

Live credential acceptance is **user-reported UI lifecycle evidence**, not an
independent Keychain item query or numeric OSStatus measurement. Neither was
queried for this acceptance:

1. After instructions to use Install Helper, approve if needed, Resume if
   paused, and connect GlobalProtect with Remember, the user reported "says
   saved in keychain". This does not separately measure each approval UI step.
2. After instructions to disconnect, quit and reopen the app, then reconnect
   (Duo allowed), the user reported "worked": no VPN login-password prompt
   appeared in the fresh app session.
3. After instructions to disconnect, select Forget Login password, quit and
   reopen, then Connect expecting the login prompt and cancel, the user
   reported "forget also worked".

This accepts the observed save, retrieval across app relaunch, and Forget
journey for **one GlobalProtect login credential only**. The provisioned app
resolves that observed journey after the historical `947be7c`/`5823319`
`-34018` failure; it does not establish every credential scenario. Certificate-
passphrase saving, locked Keychain access, saved-value replacement/update,
failure injection and Retry Save recovery remain unverified live. Other OS
versions and distribution acceptance are not established. Earlier concurrency
evidence remains scoped to its own build; reverse disconnect order and the
remaining negative/dedicated-account controls are still open.

The seven-day provisioning profile expires **2026-10-22T10:27:29Z** and must be
renewed for further valid signed verification. Follow the
[profile renewal procedure](../Configurations/README.md); do not silently change
the expected profile. Helper and runner privileges are unchanged.

PRD #4's harness is approved, but root measurement is **PENDING**. The passing
DNS fixture is not live DNS acceptance. Scoped DNS is not implemented. Route
application exists only in the opt-in route-slice build (see the route-slice
result below). None of this closes PRD #1, #3 or #4.

## Route-slice live result (2026-11-20)

On macOS 27.2.1 with an Apple Development signed build, the user ran PRD #4's
route-only slice on this Mac. The build was reviewed commit `f5ec8e5` as run
`route-slice-1` (`ZEOVPN_ROUTE_SLICE=1`). `app:build-live` and
`app:verify-live` both reported route-slice mode. The installed app's CDHash
matched the frozen bundle, and the helper carried the route-slice marker. The
helper journal was schema 2 with no leases or engine records before install.

- **Connect.** One AnyConnect client-certificate profile, IPv4 only, pushed six
  split includes from `/8` to `/32`. All six were installed as unscoped interface
  routes through the profile's tunnel interface. No protection route was
  needed, because no include covered the gateway. The connection details read
  "Last attempt applied: 6 tunnel routes, 0 protection routes, 0 reused host
  routes" and "DNS not applied: 2 servers, 1 domain". The user reached an
  internal service by address through the tunnel.
- **Disconnect.** The six routes and the tunnel interface were removed and no
  runner remained. The IPv4 and IPv6 route tables matched the pre-connect
  baseline apart from ARP aging, and the app showed no cleanup warning.
- **Helper crash.** With the tunnel up, the helper was killed with SIGKILL.
  launchd relaunched it (second run, last signal `Killed: 9`). Its startup
  recovery left no tunnel route, no tunnel interface numbered 256 or above and
  no runner; the IPv4 table matched the baseline apart from ARP aging. The app
  reported "the helper stopped the engine", showed the last attempt's summary
  with cleanup confirmed, and showed the helper ready with 0 leases.
  `helper-journal-check.sh` then read schema 2, 0 leases, 0 engine records.
  Recovery after an engine record existed thus wrote the engine-free journal
  as v2, as designed.
- **Keychain.** In this provisioned build the profile's login password and
  certificate passphrase show "Saved in Keychain". The earlier `947be7c`
  credential-save failure did not recur; its root cause was never captured.

Not established by this run: protection-route install and recovery (no include
covered the gateway or a system resolver), IPv6 routes, two concurrent profiles,
local-network precedence, DNS, sleep, wake and roaming. The privileged-lane
cases are recorded in the next section. The route-slice helper stayed installed
after the run; the replace and restore procedure below restores a normal helper.

### Recheck at `76493c4` (2026-11-27)

On macOS 27.2.1 the user reran the slice at reviewed commit `76493c4` as run
`route-slice-20261127-0835`, after renewing the app profile. Both build steps
reported route-slice mode, and the installed app's CDHash matched the frozen
bundle. It replaced the `f5ec8e5` route-slice app from the run above: that
helper was already removed and the journal read schema 2 with 0 leases and 0
engine records. The new helper started paused and was resumed under the same
condition. Port-53 interception and other VPN clients were off; IPv4 only.

- **Failed sign-in.** A password profile whose sign-in the server rejected
  left no tunnel interface, no runner and no route change.
- **Connect.** The same client-certificate profile installed its six includes
  and the tunnel peer route on one interface numbered 256 or above, and the
  connection details read as above. The journal read schema 3 with 1 lease and
  1 engine record. The default route, LAN routes and resolvers were unchanged.
- **Disconnect.** The runner, interface and routes were removed; the IPv4
  table matched the baseline apart from ARP entries, the journal read schema 2
  with 0 leases and 0 engine records, and the app showed no cleanup warning.
  The helper line still read "1 active lease" until the window was reopened,
  when it read 0: a stale display, not a remaining lease.
- **Helper crash.** With the tunnel up, the helper was killed with SIGKILL.
  Within 7 s launchd had relaunched it, the runner and interface were gone,
  the IPv4 table matched the baseline apart from ARP entries, and the journal
  read schema 2 with 0 leases and 0 engine records.

The rerun establishes nothing beyond the run above. By the user's choice the
route-slice helper stays installed for later PRD #4 live tests.

## Helper removed and installed again (2026-12-31)

On macOS 27.2.1, one session replaced the installed route-slice app and its
helper with a new Apple Development signed build of `efa9f179`. The output of
the app's command line tool shows, in this order:

1. Before the root cases, the old app's helper was ready with 0 active leases
   and was removed. Afterwards it was installed again. It came back paused, as an
   earlier removal leaves it, was resumed, and was ready.
2. The app was quit and replaced while that helper was still registered. The
   script restarted the helper, and the new app read it as ready with 0 active
   leases.
3. The new app removed the helper and installed it again. The first try failed:
   macOS could not register it. On the second it was installed and paused, was
   resumed, and was ready.

The cause of the failed registration is not known, and the record does not say
whether macOS asked for an approval. Not shown: a denied approval, what the new
app says about the old helper without the restart
([#29](https://github.com/vtmocanu/zeo-vpn-bar/issues/29)), and a removal while a
lease is active or stale.

## Route-slice lane cases (2026-11-23)

On macOS 27.2.1 (arm64), the user ran the standalone route-slice test lane as
root (`task privileged:route-slice:build`, then
`Scripts/print-privileged-lane-command.sh --route-slice-cases`) at commit
`5d0ab9c`. The lane spawns its own helper driver and does not install or
register the helper. It uses documentation prefixes only and is IPv4 only.
These are root lane results, recorded separately from CI.

- **`network-apply-remove`: pass.** The tunnel routes were applied when the
  tunnel came up and removed on disconnect. The journal returned to v2, and the
  default routes and other helper-marked rows were unchanged.
- **`network-crash-recovery`: pass.** The helper was killed with the tunnel up.
  The fixture rows were absent before recovery (measured, not attributed to the
  coordinator), and startup recovery cleared the engine journal to v2.
- **`network-lan-precedence`: pass.** The local-network include was skipped
  with the `localNetwork` reason in the status report, and the other include was
  installed. The LAN row and its route selection were kept, the fixture
  interfaces were removed, and the routing baseline was restored.
- **Cleanup: pass.** The lane's own check of resources it owns passed. After
  the run no lane or engine process and no fixture interface remained.

An earlier run at `7a2c67c` passed `network-apply-remove`, then failed
`network-crash-recovery` on its retained-file check, so `network-lan-precedence`
did not run. The test expectation was wrong: the helper unlinks the client
identity file once TLS connects, so with the tunnel up the file is already
gone. `5d0ab9c` now requires the file to be absent in that case.

Not established by that 2026-11-23 IPv4 run: IPv6 routes, live protection-route installation
(the fixture gateway is on loopback), two concurrent profiles, DNS, sleep, wake
and roaming.

**IPv6 apply and remove (2026-11-24, at `c97375f`, macOS 27.2.1 build
`26B131`, arm64).** The user ran the route-slice lane as root through a
reviewed wrapper; the lane exited 0. All four cases passed:
`network-apply-remove`, `network-apply-remove-ipv6`, `network-crash-recovery`
(fixture rows absent before recovery, measured) and `network-lan-precedence`,
and the owned-resource cleanup check passed. IPv6 routes are now established
for apply on up and removal on disconnect; IPv6 crash recovery was not covered by that run (see below).

`network-apply-remove-ipv6`: the fixture pushes only
the IPv6 documentation include `2001:db8:1::/64`, with the IPv6 tunnel
assignment `2001:db8::10/64`. Once up, the owned utun must carry `192.0.2.10`
and `2001:db8::10` as host addresses (the kernel's IPv6 link-local address is
tolerated, nothing else), the journey's own status report must show one
installed route, no protection route and no skips, and a fresh IPv6 dump must
show exactly one row for the prefix, the slice's tunnel route on the owned
utun. After disconnect the row and the utun are gone, the journal is
engine-free v2, and default routes and other helper-marked rows of both
families are unchanged. Host IPv6 connectivity is not required. IPv6 crash
recovery is covered by `network-crash-recovery-ipv6` below.

**IPv6 crash recovery (2026-11-25, at `7614a5a`, macOS 27.2.1 build `26B131`,
arm64).** The user ran the route-slice lane as root through a reviewed
wrapper; the lane exited 0. All five cases passed, including
`network-crash-recovery-ipv6`: after the driver was reaped the IPv6 row was
already absent (measured, not attributed), and startup recovery cleared the
engine journal to v2. The owned-resource cleanup check passed. IPv6 apply,
removal and crash recovery are now established for the route-only slice.

`network-crash-recovery-ipv6`: as
`network-crash-recovery`, with only the IPv6 include. Before the helper is
killed the utun must carry both host addresses, exactly one IPv6 tunnel row
for the prefix and no IPv4 fixture row, with the live engine journal (schema 5;
schema 3 in runs before M2). After the
driver is reaped the case records whether the IPv6 row survived the utun
teardown, without attributing its removal. Right after startup recovery no
fixture row of either family remains, the journal is engine-free v2, and
defaults and marked rows of both families are unchanged.

### Local network, silent gateway, left-out route and bound check cases (2026-12-31)

On macOS 27.2.1 (build `26B131`), the user ran these cases as root, with the
lane built from `efa9f179`. Each passed, with its own resources removed
afterwards. All use stand-in gateways and documentation addresses, over IPv4.

- **`network-leave-out`: pass.** The left-out ranges were not seen on the tunnel
  of the profile that leaves them out, and the other profile carried them. It had
  also passed at `c08e414a` earlier that day.
- **`network-local-range`: pass.** The route was taken off the tunnel and put
  back, the VPN and its other route stayed, and the report matched the kernel.
  Measured: after the fixture's own on-link route had gone, macOS did not put
  it back by itself.
- **`network-silent-vpn`: pass.** The second attempt came after 125 seconds and
  carried sent data with the first sign-in, in the same process, on the same
  tunnel and routes. Measured: of 20 datagrams the interface counted 20 while the
  VPN's program was reading, and 1 while it was stopped. At `ac999a3c`, earlier
  the same day, this case had failed; the runner was corrected in between.
- **`network-bound-check`: pass.** The sockets of a VPN's checks stayed in their
  own tunnel or sent nothing. With two VPNs connected, checks of an address
  behind their own VPN went into its tunnel; the stand-in server does not answer,
  so they timed out. Checks of an address behind only the other VPN, or behind
  neither, were skipped and sent nothing. Checks that were under way when the VPN
  left were skipped as not ready. After the VPN had gone, and after it came back,
  the old sockets and the old period sent nothing. macOS gave the
  returning tunnel a new interface number, so a number that is used again was
  not tested. At `c08e414a` the case had been inconclusive, through a fault of the
  case itself.
  The case has since got a step that has not run yet: the stand-in server
  answers one name check through the first VPN. That check has to pass, with its
  question seen in that VPN's tunnel and nowhere else. It is not a website check.
- **The ordinary root cases: pass**, in the same session, with the lane's normal
  build of `efa9f179`. macOS 14, then still in the
  lane's list, was not run for want of a host. macOS 15, the oldest supported
  version now, was not run either.

Not shown by any of them: a real gateway, sleep and wake, or a real change of
network. What the first three do is described below.

### What the local network and silent gateway cases do

`Scripts/print-privileged-lane-command.sh --route-slice-cases network-local-range`
and `... network-silent-vpn` each run one case alone (PRD #4 M5 and M6), with the
stand-in gateway and documentation addresses. Like every root lane they need
the app's helper off, so no VPN of the app can stay connected meanwhile.

`network-local-range`: a VPN holds `198.51.100.0/24` and `203.0.113.0/24`.
Then a fixture interface gets an address in the first range. The helper must
take that route off the tunnel, keep the VPN and the other route, and put the
route back when the interface is gone. The rule that only private ranges may
do this is replaced for the documentation range, so this case does not test
that rule. Whether the kernel then uses the local network is measured, and
the report must say the same.

`network-silent-vpn`: first a measurement of the interface's count of sent
packets, for datagrams of another program, with the VPN's program running and
stopped. Then the agent asks for a new connection as the app does. The gateway
takes it and does not answer; after about two minutes the runner must try
again by itself with the first sign-in, and a datagram sent into the tunnel
must reach the gateway, with the same process, tunnel and routes. It does not
show that a real gateway still accepts the first sign-in, how the app decides
that a VPN is frozen, or that data comes back.

### Another router lane case (passed 1 January 2027)

`Scripts/print-privileged-lane-command.sh --route-slice-cases network-router-change`
runs one case alone (PRD #4 M5), with stand-in gateways and documentation
addresses. Two VPNs cover one documentation resolver and share its protection
route; the way out to it is a route of the case over two fixture interfaces.
The case points that way at a router on the other interface. Within 15 seconds
the helper must change the protection in place, with one of the two allowed
routes in every readable dump. Then that interface loses its address. Whether
macOS removes the routes with it, and how long the address was routed into a
tunnel, is measured. With a way out again, the protection must name it within
15 seconds, both VPNs must stay, and none is left at the end. It does not show
a real change of network or of the default route.

### Refused removal lane case (passed 1 January 2027)

`Scripts/print-privileged-lane-command.sh --route-slice-cases
network-removal-refused` runs one case alone (PRD #4, issue #144), with
stand-in gateways and documentation addresses. Two VPNs cover two documentation
resolvers, and each resolver has a protection route. Then one of the two is no
longer a resolver of the Mac, and the test refuses the one removal that the
helper asks for. The test supplies the list of the Mac's resolvers, refuses the
one removal that the helper asks for, and later takes that route away itself.
The route must stay as it was and its record must say `removing`; the other
protection must still follow the way out to another router within 15 seconds,
and both VPNs must stay. A third VPN must be refused, and the helper must not
write at the old route's address again. After the case has taken the route
away, the record must go; the third VPN is still refused until the VPN that
holds the record disconnects, and then it must connect, without a clean-up by
hand. Before the VPNs, the case proves that such a route goes with its
interface. It does not cover two removals that fail at once, nor why a real
removal would fail.

### Names while connected lane case (passed 1 January 2027)

`Scripts/print-privileged-lane-command.sh --route-slice-cases names-while-connected`
runs one case alone (PRD #4). A VPN connects without an approval for its DNS,
so nothing is in place. Then the agent gives the user's yes, as the app does.
The names must come into place on the same connection: the same process,
tunnel and route, the resolver entry, the guard and the host routes of the
server and its neighbour. After the disconnect none of these remains. The
approval stays, as it should, in the run's own helper store, which is deleted
with the run's files. The case measures the time from the signal that asks the
agent for the yes. It reads the system's state and does not
show that a program's lookup was answered.

### Silent DNS server lane case (run 1 January 2027, not decided)

`Scripts/print-privileged-lane-command.sh --route-slice-cases network-silent-dns`
runs one case alone (PRD #4, acceptance example 6), with one stand-in gateway.
Its DNS server inside the tunnel answers, is silent, and answers again, each
time when the case says so. Another service in the same tunnel works all the
time.

While the server is silent, the app's own question and its own judgement must
lead to the warning and not to a reconnect; the first answer must end the
warning. The case shortens the app's limits of 90 and 180 seconds to 8 and 16,
and the warning may come neither before its time nor after it.
Names of the VPN must get no address and no "no such host", and the questions
must have come to the silent server. No such question may leave the Mac outside
the tunnel: every interface is watched, and a control before and after shows
that the watch works. A name that is not the VPN's must still get an answer
within 5 seconds, and its question must be seen outside the tunnel and never in
it. Which server gave the answer is not shown. Without such an answer before the silence, for example with encrypted questions, the case is inconclusive.
In each phase the resolver entry, the guard, the routes, the tunnel, the process and the gateway's connection must be
the same.

What is only measured: the result of `getaddrinfo` in the silence, which has one
error for a missing answer and for "no such host", and how long each lookup
took. The case does not show an encrypted question, one over TCP that is cut in
two packets, the app's window or the
output of `zeovpn`.

Seen on 1 January 2027: with the server answering, a name of the VPN was
answered, and the question for the other name was seen outside the tunnel. Its
answer came at once as "no data", which the case did not count as an answer,
so the case ended as not decided. While the server was silent, the warning came
in its time, and a name of the VPN ended after 30 seconds without an address
(`getaddrinfo` said "no such host", which is only measured); after the server
answered again, the name did too. The other name was not asked during the
silence, so that part has not run.

### Approved names lane case (passed 1 January 2027)

`Scripts/print-privileged-lane-command.sh --route-slice-cases names-approved`
runs one case alone (PRD #4): four connections, one after the other, through
one helper and one stand-in gateway. Each disconnect must remove the
connection's resolver entry, guard, routes and tunnel. The gateway and the
stored approval stay on purpose; the last clean-up removes them.

1. Connected without an approval; the agent gives the yes, and the names come
   into place.
2. The names are in place from the start, without a question. Then the agent
   takes the approval back, as the app does. The resolver entry, the guard and
   the host routes must go and stay away for 31 seconds, on the same
   connection.
3. Nothing is published, and the VPN asks again.
4. The profile leaves out the gateway's names and routes and has one name, one
   route and one DNS server of its own. The tunnel has only that route, and the gateway's is in
   the routing table for no interface, before the yes and after it. After the
   yes, the resolver entry holds only the profile's own name, at the profile's own DNS
   server and not at the gateway's, and macOS shows one resolver for that name
   with that server alone, and none for the gateway's name or server.

Like the case above, it reads the system's state. A helper that starts again
between two connections is not tested. The run has a helper of its own, so it
does not show the installed one.

### What the left-out routes case does

`Scripts/print-privileged-lane-command.sh --route-slice-cases network-leave-out`
runs one case alone (PRD #4 M4). Profile A's gateway pushes `198.51.100.0/24`
and `203.0.113.0/24`; A leaves out the first and `203.0.113.0/26`, which is
exactly what profile B's gateway pushes. The case reads the routing table and
asks the kernel which interface it picks for an address in each range:

- With A alone, only the rest of A's second network is on A's tunnel. No
  left-out address goes there.
- With both up, B carries the two ranges and A keeps the rest.
- For three seconds after B's release is confirmed, no read shows that A took
  the ranges over. A change between two reads, or later, is not ruled out.
- After A left, no route of the case remains and the default routes and
  helper-marked rows are as before.

It shows what the kernel selected at those moments, not that packets arrive.
It sends none, so it needs no list of allowed filters. It exits with 0 for a
pass, 70 for a failure (last record `exposed` for a left-out range on A's
tunnel, `fail` for anything else that is wrong) and 75 (`inconclusive`) when it
could not look, for example because a connection did not come up. In each of
these the last record says that the cleanup is complete. Any other end says
nothing about the cleanup. IPv4 only.

### Scoped-DNS lane cases (2026-12-28)

`dns-readback-drift` and `dns-crash-recovery` both passed as root on macOS
27.2.1, together with the other route-slice cases of that time, with the lane
built from `e00bf57f`. They passed again in two later sessions of the same day.

The two cases (PRD #4 M3 D3c) are described here. The lane
gateway pushes `192.0.2.53` for `a.fixture.test` with the `192.0.2.0/24`
include, and the lane writes the fixture activation record into the journey's
own helper store, owned by the root lane process.

- **`dns-readback-drift`.** Once the helper reports DNS configured, the lane
  reads the run's one resolver and guard from the v6 journal, matches them in
  the dynamic store and the kernel, re-reads the key and removes only it. It
  then expects **DNS failed** while the engine stays up, the tunnel route kept,
  the guard row and the journal records released, and no helper key at any
  sample for at least two 15-second revalidation intervals. After disconnect
  nothing remains.
- **`dns-crash-recovery`.** The helper runs in the lane's driver process and
  is killed. Before recovery, the key must be gone with the dead helper's store
  session while its v6 records and the guard row remain. Startup recovery runs
  in a fresh coordinator in the lane process (another process, not a launchd
  restart); right after it there is no key, guard, include row or rendered
  resolver, and the journal is engine-free v2.

When DNS is not reported configured within 60 seconds, either case fails and
writes `dns-step` `observed` records: what the status replies said, how many
journal reads showed no publication (and how many were unreadable or did not
match the attempt), then up to four read-only looks taken while the helper held
the publication. A look's time counts from when the lane first read the
published journal record; the helper added the key before that, by an
unmeasured amount. Each look is pinned to the attempt by a journal read before
it and one after it (`journal-after-held` when nothing changed), and says
whether the stored value matched, how the resolver was rendered, the interface
selected for the fixture server, and whether the journaled guard matched. A
last `after-timeout` look shows only what cleanup left. The records hold
labels, counts and times, never another resolver's domain or address.

Missed readiness, hard-add rollback, store-session loss and a crash with the
key still present are covered by offline tests only.

Live protection-route installation stays parked. The production planner
reuses an existing host route to the gateway, so a gateway on a loopback alias
would only exercise that reuse. A real install needs the fixture served from a
non-local address, for example on a controlled VM or second host reached
through a fixture-owned covering route on a separate transit subnet, with an
include that contains the endpoint and stays outside that subnet.

## Build a frozen app

Run signing on the host outside an agent sandbox, with the pinned Task binary
on `PATH`. Keep `Configurations/LocalSigning.xcconfig` gitignored and local.
Set `ZEOVPN_LIVE_SHA` to the full reviewed commit SHA and choose a fresh
`ZEOVPN_LIVE_RUN` name:

```sh
export ZEOVPN_LIVE_SHA="$(git rev-parse HEAD)"
export ZEOVPN_LIVE_RUN=first
task app:build-live
task app:verify-live
```

The builder archives that commit into
`.build/live-app/<sha>/<run>/source`, copies the local signing file privately,
and checks every tracked file's raw Git blob hash and executable bit before
and after building into that run's `DerivedData`. No tracked symlinks or
submodules are supported. Source extras are rejected except the validated
local signing file, declared `.build`, `.swiftpm` and `.deps` output trees,
and the exact empty directory chain xcodebuild creates at
`ZeoVPNBar.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/configuration`.
Any file, symlink or other directory inside that chain is still rejected.
Archive attribute transformations fail the Git-object check. It refuses to overwrite a run.
Choose a new run name to retry a failed build. The app is
`DerivedData/Build/Products/Integration/ZeoVPNBar.app` within the run directory.
No task installs the app or registers its helper.

The local signing copy allows only blank lines, `//` comments, exactly one
`DEVELOPMENT_TEAM =` assignment with a canonical ten-character value, exactly
one UUID-valued `ZEO_APP_PROVISIONING_PROFILE =` assignment and at most one
`ZEO_APP_BUNDLE_IDENTIFIER =` assignment. Includes, other
settings, duplicate assignments and symlinked signing paths are rejected.
Validation examines the copy used by the build. The UUID asserts the expected
app profile in Xcode's standard cache, not an explicit Xcode signing selection.
Only the app Integration target uses Automatic signing; its explicit and legacy
profile selectors are empty. The helper and runner retain Manual Integration
settings without profiles. The builder permits no provisioning-update or device-
registration flags and fails if the embedded profile differs from the frozen
expected bytes; it never silently updates the local UUID. See
[Signing configurations](../Configurations/README.md) for supported manual
acquisition, profile applicability checks and renewal. Host builds keep Xcode's
manifest, plugin and build-script sandboxes enabled. The app validation phase
declares the exact local signing file as an Integration input; declaring only
its parent directory does not grant child-file access in Xcode's script policy.

Reverification checks the frozen source again and executes a fresh Git archive's
verifier only after checking that archive against the reviewed tree. A receipt
binds the signing-copy digest, frozen selected and embedded profile SHA-256
digests, and each app/helper/runner architecture's CDHash; reverification must
match it. The selected profile is copied owner-only to `app.provisionprofile`
inside the run directory, outside the attested source tree. The embedded profile
must match that copy byte for byte. Reverification uses the frozen profile, not
the original cache, and rechecks expiry, current-device applicability and actual
signer authorization. Cache renewal or removal does not change an existing run;
expiry still invalidates its verification. These owner-only receipts detect drift; they are
not external authentication against the same user who owns the run directory.
The builder and tree checker run from the working tree's `Scripts` directory
and are trusted tooling; this check does not authenticate those tools.

The explicit build invocation supplies `ZEOVPN_LIVE_XPC` and
`ZEO_SIGNED_INTEGRATION` globally to Xcode's Swift compiler, including package
targets. Verification requires actual compiler invocations for HelperClient,
ZeoVPNBarUI, RunnerTrust and ZeoVPNHelperCore on arm64 and x86_64, with both flags and without
DEBUG or the ad hoc runner condition. It also checks live transport and status
types in both app slices and the listener in both helper slices, no ad hoc verifier marker, and the existing signed
bundle, bilateral requirement, hardened-runtime, entitlement and runner-hash
contracts. Failure stops the lane. `check:live-app-controls`, also run by
`check:signed-verifier-controls`, tests those guards without a signing identity,
along with committed-source selection, private local signing and refusal to
overwrite a frozen run. Effective entitlement reads inspect both architectures.

The pre-existing OpenConnect stack cache is reused without content hashes.
Source-tree attestation does not attest that cache; adding cache-content
verification remains a separate follow-up.

Build logs and products may contain private signing metadata and local paths.
They remain under gitignored `.build` with owner-only permissions. Record only
sanitized results; do not attach raw logs to issues or commits. Keep the source,
staging products and installed app frozen while a human run is underway.

## Measure registration and Keychain access

Quit other app copies. Install the verified frozen app in `/Applications`
after checking the destination. The SDK recommends this location and recommends
unregistering before re-registering a changed daemon executable. Use the
existing gated Remove Helper action before replacing a registered build.
A helper left running from a replaced build that no longer answers is reported
as not responding; [Troubleshooting](troubleshooting.md#the-helper-is-not-responding)
gives the manual restart and its risk (issue #29).

1. Launch the installed app. Use **Install Helper**. Record the resulting
   registration status. If approval is required, open System Settings and have
   an administrator approve the helper in Login Items.
   Both initial `.notRegistered` and `.notFound` observations offer Install
   Helper. The local host reported `.notFound` before its first registration,
   with no background-task registration record. A thrown registration call is
   resolved using refreshed status: approval-required or ready suppresses the
   registration-failure message on the Helper page, including on a later activation or refresh;
   absent or unavailable status keeps it visible. Other messages are retained.
   Connect stays
   gated until approval and healthy XPC.
2. Return to the app. Activation refreshes status; **Check Again** is also
   available while approval is required. Connect becomes available only after the real
   client negotiates and receives healthy active-mode status from the helper.
   Registration alone is insufficient evidence of trusted XPC.
3. If registration fails, capture the numeric failure on the host from unified
   logs for service management and background task management, `sfltool dumpbtm`
   and `launchctl print` for the helper label. Sanitize before recording.
4. With the helper ready, create a neutral throwaway profile using
   `vpn.example.com`, then select Connect. Credential resolution reads the
   Data Protection Keychain before gateway authentication. Record the UI's
   OSStatus. `-34018` identifies missing entitlements. A missing item or a
   credential prompt does not prove Keychain writes work.

If either capability fails, stop dependent work. The app-only Integration
provisioning contract above is now implemented; the earlier empty-app-entitlement
contract is historical for this lane. Profile renewal must retain the agreed
app-only scope and expiry checks. Any further signing or provisioning change
requires an agreed plan; paid Developer Program signing and notarization remain
separate distribution work.
Never substitute file-based Keychain storage, ad hoc daemon signing, broader
peer requirements or a different daemon installation mechanism.

## Real concurrent connection run

After both prerequisite measurements permit connection, enter real profile
configuration and secrets only in the app. Connect Profile A and Profile B
concurrently, verify both independently, then disconnect each separately.
Remember stages a credential in memory and commits it only after successful
authentication. A user-selected Remember run, reconnect and Forget can provide
separate persistence evidence; a neutral profile cannot provide that evidence.

Use the app's gated Remove Helper flow for cleanup. It requires helper cleanup,
a fresh quiescing health response with zero leases, and the app's ledger policy
before service unregistration. The helper root is retained, so a reinstalled
helper comes back paused and needs Resume: `zeovpn helper install` then exits 5
with the helper `paused`, and `zeovpn helper resume` (or Resume Helper) makes it
ready. Record actual outcomes, including failures.

Record the reviewed SHA, macOS version, signing identity class, registration
and approval states, trusted XPC outcome, Keychain statuses, concurrent profile
and interface counts, independent disconnects and cleanup. This run does not
establish macOS 14 coverage, dedicated-account negative controls, notarized
distribution or any unexecuted acceptance item.

## Route-slice helper: replace and restore

**For builds from before routes and names were in every build.** Use the scripts
of the commit that was built: later ones have no build mode.

PRD #4's route-only slice is tested with a signed route-slice run
(`ZEOVPN_ROUTE_SLICE=1`; see [Signing configurations](../Configurations/README.md)).
That helper replaces the normal one for the test and is replaced again
afterwards. Each step below needs the user's own authorization for that run;
privileged-lane runs and installed-app runs are authorized separately and use
separate downtime windows. Record sanitized results only.

The helper's journal is
`/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper/journal.json`
(root-owned). A route-slice helper writes schema 5 while any engine record
exists, and schema 2 once none remains; route-slice runs from before M2 wrote
schema 3 instead. A current route-slice helper reads schema 3, and its next
write is schema 5 (or schema 2 if no engine record remains). A route-slice
helper from before M2 reads schema 3 but refuses schema 5. A normal helper
reads schema 2. It refuses schema 3 and schema 5 before interpreting them,
keeps the bytes and stays quiescing. Never delete, edit or replace the journal
by hand.

Read-only checks used below print nothing secret. `Scripts/helper-journal-check.sh`
is a structural prerequisite check, not a full journal validation: run as root,
it requires an integer schema 2, 3 or 5, a `leases` array of at most 128 entries
and a dictionary for each lease, then counts the leases that carry an `engine`
dictionary. It prints the schema and that count, or `STOP:` with the reason. A
missing, unreadable or malformed journal is a stop, never an acceptance. It
writes nothing.

```sh
sudo Scripts/helper-journal-check.sh
launchctl print system/io.github.vtmocanu.zeo-vpn-bar.helper 2>&1 | head -2
netstat -rn -f inet; netstat -rn -f inet6
```

"The service is absent" below means `launchctl print` reports exactly
`Could not find service "io.github.vtmocanu.zeo-vpn-bar.helper" in domain for system`.
Any other output, including a permission error, is not absence.

### 1. Install the route-slice helper

1. No connection is active and the app shows no "Route cleanup not confirmed"
   line. Use **Remove Helper**: it requires helper cleanup and a fresh
   quiescing health reply with zero leases. Quit the app, then confirm the
   service is absent.
2. If the app profile has expired or expires before the run ends, renew it first
   with `task app:renew-profile UPDATE=1` (see
   [Signing configurations](../Configurations/README.md)). Then build and verify one reviewed commit, with its SHA, run name and mode pinned
   in both commands:

   ```sh
   slice_sha='FULL_REVIEWED_SHA'      # replace with the reviewed commit
   slice_run='FRESH_RUN_NAME'         # replace with a new run name
   ZEOVPN_LIVE_SHA="$slice_sha" ZEOVPN_LIVE_RUN="$slice_run" ZEOVPN_ROUTE_SLICE=1 task app:build-live
   ZEOVPN_LIVE_SHA="$slice_sha" ZEOVPN_LIVE_RUN="$slice_run" ZEOVPN_ROUTE_SLICE=1 task app:verify-live
   ```

   Both must report `in route-slice mode`. Verification refuses a run recorded
   in another mode.
3. Check the destination, install the verified app in `/Applications`, launch
   it and use **Install Helper**. Approve in Login Items if asked.
4. A reinstalled helper starts quiescing, because Remove Helper leaves that mode
   in place. Quiescing alone is expected and does not mean routes were kept. Use
   **Resume Helper** only when health is quiescing with zero leases and
   `helper-journal-check.sh` prints schema 2 with 0 engine records. Otherwise diagnose the reported
   cause before going on.

### 2. After the test: restore a normal helper

1. Disconnect. The app must show the ended attempt's summary without
   "Route cleanup not confirmed". If the warning is shown, use the cleanup
   retry while the route-slice helper is still installed. Do not replace the
   helper while the warning remains.
2. Record the route tables. The tunnel routes and protection host routes must
   be gone.
3. Use **Remove Helper**. It is refused while any engine record, and so any
   protection route, remains. Quit the app and confirm the service is absent.
4. `helper-journal-check.sh` must print schema 2 with 0 engine records. On `STOP:`, stop
   and diagnose. If it prints schema 3 or 5, the
   route-slice helper still holds state: reinstall that same verified
   route-slice run, let it recover, and repeat from step 1. A normal helper must
   never be installed over a schema 3 or schema 5 journal, and a route-slice
   run from before M2 must never be installed over a schema 5 journal.
5. Build, verify and install a normal run. Pin normal mode explicitly, since an
   exported `ZEOVPN_ROUTE_SLICE=1` would otherwise be inherited:

   ```sh
   normal_sha='FULL_REVIEWED_SHA'     # replace with the reviewed commit
   normal_run='FRESH_RUN_NAME'        # replace with a new run name
   ZEOVPN_LIVE_SHA="$normal_sha" ZEOVPN_LIVE_RUN="$normal_run" ZEOVPN_ROUTE_SLICE=0 task app:build-live
   ZEOVPN_LIVE_SHA="$normal_sha" ZEOVPN_LIVE_RUN="$normal_run" ZEOVPN_ROUTE_SLICE=0 task app:verify-live
   ```

   Both must report `in normal mode`. The helper starts quiescing.
   **Resume Helper** under the same condition as above.

Record the reviewed SHA, run names and modes, the journal schema and engine
count before and after each replacement, the route tables before and after,
the helper health states, and any refusal with its reported cause.
