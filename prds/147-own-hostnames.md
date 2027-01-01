# PRD #147: Your own hostnames

- **Issue:** [#147](https://github.com/vtmocanu/zeo-vpn-bar/issues/147)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Planned. The method is a recommendation until it has been measured (M1).
- **Depends on:** the published names of [PRD #4](4-split-routing-and-scoped-dns.md), which are merged. No unfinished PRD blocks it.

## Problem

Some servers behind a VPN have no name in DNS, or the name leads to the wrong address. Today the user writes a line into `/etc/hosts` by hand, with administrator rights. That line counts all the time, also without the VPN. Then the name points to an address that belongs to somebody else on another network, or to nobody.

## Outcome

The user gives a name an address in Zeo: for one VPN, where it counts only while that VPN is connected, or for all networks, where it counts while the user is in front and their Zeo is open. Both also work from the command line.

Acceptance examples:

1. "Work VPN" has the entry `git.example.com`, `192.0.2.10`. The user saves it and confirms with Touch ID or the password. While the VPN is connected, `git.example.com` leads to `192.0.2.10`. After the disconnect a fresh lookup by macOS goes the way it went before.
2. The helper is killed while the entry counts. The entry is gone from the DNS settings that macOS uses, and after at most the time measured in M1 a fresh lookup no longer gets `192.0.2.10` from Zeo.
3. `zeovpn host add --vpn "Work VPN" git.example.com 192.0.2.10` saves the entry and says that it waits for approval. It does not count before the user has approved it in the app.
4. `/etc/hosts` already has a line for `git.example.com`. That line counts, Zeo does not change the file, and the entry says why it has no effect.
5. Two connected VPNs have different addresses for the same name. The one that connected first keeps it, and both pages show which one counts.
6. An entry for `app.example.com` counts. Another VPN connects, and `app.example.com` is one of its approved names. The entry gives way before that VPN's names are published, the VPN's DNS starts as usual, and the app says so.

A program can keep an answer of its own for longer, and an open connection stays open. Zeo cannot change that, with any method.

## Out of scope

- Changing `/etc/hosts`, or taking over the lines in it.
- Wildcards, names without a dot, and other names for the same server (aliases).
- IPv6 addresses. An entry has one IPv4 address, and an IPv6 question for its name gets an empty answer.
- Names from an imported file, a VPN server or a shared list.
- Passing questions on to another DNS server.

## What counts when

- An entry of a connected VPN beats a global one.
- If two connected VPNs disagree, the one that connected first keeps the name, and the other one takes over when it disconnects. Zeo warns and names the VPN that counts.
- A line in `/etc/hosts` beats both.
- An entry for a name that is one of the approved names of any connected VPN is left out, and the page says so. It would take every name below it from that VPN's DNS servers. This is checked again when a VPN connects or its names change. Then the entry goes first: it must be gone from the DNS settings that macOS uses before the VPN's names are published. With two settings for the same name, the helper's check after publishing never becomes ready, and the VPN's DNS would not start. Names that are not approved push nothing aside, so a server cannot take a name away by sending it.
  - **This order, first remove and then publish, has a gap.** From the moment the entry is gone until the VPN's DNS is in use, a lookup of the name goes where it would go without Zeo, usually to the Mac's normal DNS server. That server then sees the name, and its answer may stay for a while. This plan accepts the gap, because in this order the two settings never stand together; whether another method could avoid it has not been examined. The helper keeps it short: everything that can be prepared or refused before is done before the entry goes. M1 measures how long it is. The guide says so.
  - **If the VPN's DNS then does not start,** the entry comes back, if it still counts otherwise. First the VPN's setting must be seen gone from the DNS settings that macOS uses. If that cannot be seen, the entry stays out and the app says so. The same order counts when the VPN disconnects.
- An entry *below* a VPN's name, such as `git.team.example.com` with a VPN that has `team.example.com`, counts. That is the usual case. It takes this name, and the names below it, from that VPN's DNS servers, also if the entry belongs to another VPN or is global. If it is global or of another VPN, the page of the VPN with `team.example.com` says so too.
- An entry *above* a VPN's name, such as `example.com` with a VPN that has `team.example.com`, should not disturb it, because macOS takes the longest match. M1 measures that. If it is not so, work stops, because then an entry below a VPN's name is not sure either.
- **Names below an entry do not exist while it counts.** With an entry for `example.com`, `www.example.com` no longer works unless it has an entry or belongs to a connected VPN's longer name. macOS chooses a DNS server by the end of a name and knows no "only this name". The editor says so at every entry, and so does the question for the approval.
- **Global entries count only while Zeo is open and the user who approved them is in front,** not all the time like a line in `/etc/hosts`.
- An entry changes only where a name leads. It changes no route and no certificate check. If no connected VPN has a route to the address of a VPN's entry, Zeo warns and still uses it. It looks again when routes change.
- **After the disconnect the name is looked up as before.** If somebody else owns it in public DNS, a program then talks to them. The guide says so and advises names of the user's own organization. The same is true when a program of the user runs `zeovpn host remove`. Such a program can already do more than that, for example disconnect the VPN.
- Programs with their own encrypted DNS do not ask macOS. They do not get the entry, and their DNS provider sees the name. The guide says so.

## Modules and seams

- **`HostEntry` and its list (new, in `VPNCore`, pure).** A name and an IPv4 address. A name has only ASCII letters, digits and hyphens in its parts, is kept in lower case without a final dot, and keeps DNS's limits for its length. Input: text; output: an entry or the reason for the refusal. Refused: a name without a dot, `localhost`, `.local`, `.arpa`, a name of a VPN server in any profile or a name above it, a second entry for the same name, the address of the VPN server itself, and an address that is not an ordinary one (link-local, multicast, broadcast, all zeros). A loopback address is allowed only in the global list. At most 16 entries for each VPN and 16 global ones, and 32 in use at once. The numbers are small on purpose: macOS keeps a DNS server record for every entry, and its published source has room for 128 in all; whether that holds for the whole system is not known. It also tries a short name with each entry behind it. M1 measures the full number. The check against VPN servers runs again when a profile is added or its servers change, and before each connection. The app, the command line and the helper use the same checks.
- **Storage of the wish.** Entries of a VPN belong to the profile's network settings, in a new version of their stored form; an older app then shows the profile as one of a newer version, as it does today. Global entries are in the local preferences.
- **Approval (helper).** The helper keeps, for each user, the approved list of each VPN and the global one, in its own storage that only root can write. Only approved entries count.
  - The helper makes a proposal and the app shows exactly that: every name and address, which VPN or all networks, the VPN's servers and keys, and that names below each name stop working. The yes names the proposal. It is bound to the user, the VPN or the global list, the entries and the servers and keys, and it ends after a few minutes. If any of these changes while the question is open, the yes is refused and Zeo asks anew.
  - For a VPN the approval counts for its servers and keys, in the same form as the approval of its names; for OpenVPN these are the certificate rules of its file.
  - A new or changed entry needs a new approval. While a changed one waits, neither its old nor its new address counts, and the page says so.
  - Removing an entry needs no approval, takes effect at once and deletes its approval. Adding it again asks again.
  - `zeovpn` can change the list that waits. It has no command and no message that approves.
  - The yes comes from the signed app after Touch ID or the password. The helper can check that it is the app, not that somebody was asked.
- **Several users of one Mac.** A DNS setting of macOS counts for everybody on the Mac.
  - The entries of a VPN count for everybody while that VPN is connected, like its DNS names.
  - Global entries count only while the user who approved them is the one in front and their Zeo is open. At a user switch, a logout or a quit they go away, and after a restart of the Mac they count again once Zeo is open. The helper finds out by itself who is in front, and notices the end of the app by its closed connection. It does not wait for the app to say so, because an app that crashed says nothing. At the login window and while users are being switched nobody is in front, so no global entry counts. While an entry stands the helper does not count as idle, which matters for its replacement after an update (issue #29). So two users never have global entries at the same time. Background programs of other users see them during that time; the guide says so.
- **Answerer (new; recommended method).** A child process of the helper without root rights, with one fixed user ID of its own, just outside the range of the VPN engines. There is never more than one answerer, and it serves all entries. It starts with only a connection to the helper. The helper records it first, and only then gives it the bound sockets and the approved list that counts now, and nothing else: no file and no other network. If the helper ends before that, the child holds nothing and ends by itself.
  - It answers an IPv4 question for an entry with its address, and any other type for that name with "the name exists, no such record". A name below an entry gets "no such name" at once, or the empty answer if another entry is below that name, because "no such name" would make that entry disappear too. Everything else is refused. It never asks another server.
  - Bounds, checked in the answerer: 32 names; one question in each packet, without compression; at most 512 bytes in and out; at most 8 TCP connections at once, each closed after 2 seconds; no state kept for a UDP question; a fixed number of questions per second. Answers live for a few seconds only.
  - It writes no log of questions. Any program of this Mac can ask it and so learn the entries. That is the same as with `/etc/hosts`, which everybody can read.
- **Order of its life (helper).** The helper binds a free port on this Mac's IPv4 loopback address only, without sharing it, starts the child, waits until it answers through that port, and then publishes the entry. To stop, it removes the entry, checks that it is gone from the DNS settings that macOS uses (not only from where it was written), waits the time measured in M1, and then closes the sockets. If it cannot see that, it keeps the sockets and reports that the cleanup is not finished.
  - The helper keeps its own copy of the sockets for as long as the entry stands. So if the child ends, no other program can take the port. The helper then removes the entry at once, before lookups run into their time limit, and says so in the app.
  - If the helper ends, macOS drops the entry. The child sees that its connection to the helper is closed and answers nothing more. It does not look at any settings and has no time limit: it holds the sockets until the next helper ends it. Without a next helper it stays, silent, until the Mac restarts. For that it has a process group of its own, because macOS otherwise ends what a stopped service leaves behind.
  - The helper looks at this one user ID when it starts, and again before it starts any answerer. A process there is the old child; it needs no record for that, but checks that it is Zeo's own program. It reads from macOS which ports this process holds, and sees that none of the DNS settings that macOS uses points to one of them any more. Then it waits the measured time, looks at both once more, checks that it is still the same process and not a new one with the same number, and only then ends it.
  - If one of these checks gives no clear answer, if it cannot tell whether a process with this ID is there, or if the process is not Zeo's program, it leaves everything alone, starts no new answerer and publishes no entry, and the app says that the cleanup is not finished. So there is never a second child that holds a port.
  - Because the ID is outside the range of the VPN engines, the helper's two sweeps of leftover processes never touch the child, also not with unreadable records or in an older helper version. No VPN can get the ID.
  - Removing the helper in Zeo ends the child too, in the same order. If the app is only deleted, the child can stay until the Mac restarts: harmless, but visible in a list of processes. The guide says so.
  - **Limit:** if the helper and the child are killed at the same moment, the port is free while macOS may still use the entry for a moment. M1 measures how long. If another program can answer a lookup in that moment, work stops.
- **Resolver entry (new type beside the existing one).** A key of its own, a port, the names as match domains, a journal record of its own in a new journal version that is written only while such a record exists, and an owner of its own. The entries of a VPN live as long as its lease; the global ones have their own switch. The existing entry of a VPN stays as strict as it is, and its count of other VPNs' servers does not include this one.
- **Places that must learn about it.** The app's texts and checks that say which DNS server answers a name, and the session scripts that refuse a DNS server on loopback.
- **Names in text.** No entry goes into a log, a notification or diagnostics. Demo mode shows made-up entries. `zeovpn host list` prints them, because the user asks for them.

## Testing decisions

- `HostEntry`: every refusal and bound, in `Tests/VPNCoreTests`.
- Which entry counts: VPN over global, two VPNs, the handover at a disconnect, an entry that equals a VPN's name. Pure, in `Tests/ZeoVPNHelperCoreTests`.
- Answerer, as a plain process without root: broken, oversized and truncated questions, compressed names, other types and classes, TCP that never sends, too many connections, the child killed, the helper's end closed, the sockets held after that until it is ended from outside.
- Recovery: the old child is spared by both sweeps and is ended only after the entry is seen to be gone and the time is over. Unreadable settings, unreadable ports or a process that changed during the wait do not end it, another program with the same user ID is not ended, and no second answerer starts beside it. Removing the helper ends it.
- Approval: the helper refuses an entry that is not approved, an approval for another server or key, a yes to a proposal that has changed or ended, and a removed entry that is added again.
- On a real system: a root lane with test names only. `getaddrinfo`, `dscacheutil` and a browser.

## Milestones

### M1: One approved name works while its VPN is connected

Blocked by: none.

1. A root measurement first, in the network-spike lane, recorded in `docs/network-measurement-spike.md`. It waits for a session with root rights that takes place anyway. It uses reserved names only (`.test`, `.invalid`), sends no IPv6 traffic, never writes `/etc/hosts`, and checks after every step that nothing is left. Each point gets its own line, and "not tested" where it was not seen:
   1. a temporary entry with a port on loopback is used by `getaddrinfo` and `dscacheutil`;
   2. an entry and another DNS server with a longer, a shorter and the same name: which one is asked. Also a VPN that connects while an entry stands: the helper's check after publishing that VPN's names reads all entries and must accept this one. And the same name: the entry goes first, then the VPN publishes. How long is the gap in which neither is in use, and where do lookups go in it? Once more with a publication that fails: the entry comes back only after the VPN's setting is gone;
   3. an IPv6 and an HTTPS question for the name, and a question for a name below it, get our empty answer or "no such name", and no other DNS server sees any of these names. The Mac's own DNS servers stay as they are; the lane counts the questions that leave the Mac and those that reach its test server;
   4. after an entry is added and removed: how long a question still arrives at the port, and how long macOS gives an old answer, also an old "no such name";
   5. the helper's part is killed: when the entry is gone from the settings that macOS uses. Once more with an entry that is made to stay longer than the planned waiting time: the child still holds the port. And with a new helper that starts while the old child holds it: the old child ends only after the entry is gone and the waiting time is over. This point runs as a service of launchd with the settings that the helper has, because a program started by hand does not show what launchd ends. Such a test service needs the maintainer's yes before the run;
   6. the same with helper and child killed together, while fresh lookups run and another program tries at once to take the port;
   7. the child is killed while the entry stands: nobody else can take the port, and a lookup ends quickly once the entry is removed;
   8. the answerer does not answer: an entry published while nobody listens, a silent child, a reached limit. Does macOS ask another DNS server?
   9. how long a short name takes with 32 entries.

   A line in `/etc/hosts` for the same name stays "not tested" in the lane, because that file is the user's. That it wins is from reading Apple's source.
2. Work stops here, and the method is decided anew or goes to the user, if
   - point 1, 3 or 5 fails; for point 3 that is also a question that reaches another DNS server while the entry stands, even if it brings no answer;
   - macOS asks another DNS server in point 8, because a program could then push the name out to public DNS;
   - another program answers a lookup in point 6 or 7;
   - old answers stay much longer than the lifetime that Zeo sends;
   - the choice of the server in point 2 is not the one described above.
3. Only when the measurement has held, and no code that depends on the method before: the list in the Routes and DNS tab, the approval and the answerer, for one VPN.

Acceptance: examples 1 and 2 in the root lane. Example 4 is shown with a line that the user already has, if there is one; otherwise it is written down as not proven. **M1 stays switched off in every build that is installed or released**, because the warnings of M2 belong to it.

### M2: Zeo says which entry counts and what is missing

Blocked by: M1.

- The VPN's page shows for each entry: in use, waits for approval, or why not.
- The warnings for a missing route and for two VPNs that disagree.

Acceptance: examples 5 and 6; an entry without a route shows the warning and still counts. Only now can the feature be switched on.

### M3: The same from the command line

Blocked by: M2.

- `zeovpn host list`, `add` and `remove` with `--vpn`, and with `--json`. Adding never approves. Listing and removing need no approval.

Acceptance: example 3; removing an entry of a connected VPN takes effect without a question.

### M4: Names for all networks

Blocked by: M3.

- The global list in Settings and `--global` in `zeovpn`. Its entries count with or without a VPN, while the user who approved them is in front and their Zeo is open. Settings says so.

Acceptance: a global entry works without a VPN; a connected VPN's entry for the same name beats it, and after the disconnect the global one counts again; after a switch to another user, after Zeo is quit and after the app is killed, it no longer counts; after a restart of the Mac it counts once Zeo is open.

Each milestone updates `docs/usage.md`.

## Decision Log

- **Method: an answerer of Zeo's own, not a block in `/etc/hosts`** (recommended, not decided).

  | | Block in `/etc/hosts` | Own answerer |
  |---|---|---|
  | After a crash, a power loss or a deleted app | the line stays until the helper runs again, and the helper does not start with the Mac | nothing stays |
  | The user's own line for the same name | both addresses are used, so Zeo must look for it first | the user's line wins by itself |
  | Other programs that write the file | a change of theirs can be lost | not touched |
  | IPv6 and HTTPS questions for the name | go out to DNS, and a real answer can win | get an empty answer |
  | Names below the entry | not affected | do not exist while it counts |
  | Names without a dot | work | refused |
  | Programs with their own DNS | some read the file | some do not ask macOS |
  | Attack surface | none new | a socket that every program of this Mac can ask |
  | Code | small, in a file that others use too | more: a child process, a small DNS reader, a resolver entry of its own |

  Most of this is from reading Apple's published source of its DNS service, not measured. M1 measures what the decision rests on.
- **No third way in macOS.** Apple's DNS service can keep address records only for this Mac, but it refuses them outside `.local`, so that no program can redirect a known site. A try without root on macOS 27.2 was refused. Zeo does not look for a way around that.
- **No passing on.** Answering names below an entry would make the answerer a DNS forwarder, and [the architecture](../docs/architecture.md) wants none. Rejected for that reason, at the price of the limit above.
- **Names below an entry stop working while it counts** (2027-01-01). It is the price of the answerer. Most entries are for single servers, which have nothing below them. The editor and the approval say it. The maintainer has been told and may still overrule it; then the method is open again.
- **First connected keeps a shared name** (2027-01-01). Rejected: last connected wins, because it would move a name under open connections.
- **Global entries follow the user in front** (2027-01-01; the maintainer has been told and may still overrule it). Without that, one user could change lasting settings for another user with only their own Touch ID; for `/etc/hosts` that takes an administrator. Rejected: an administrator's approval, because it would keep other users out of a feature that is harmless for themselves.
- **An approval in the app for entries from the command line.** Any program of the user can run `zeovpn`, and a name decides where a browser goes.
- **The answerer is a child without root rights.** It reads packets from every program of this Mac. Rejected: inside the helper, which has them.
- **A child that is left alone holds the port without a time limit.** A fixed time proves nothing about what macOS still uses. Rejected too: letting the child read these settings, because it would have to start another program.
- **One fixed user ID for the answerer, and one answerer at a time.** The next helper finds the old one without a record. Rejected: the range of the VPN engines with an exception in the sweeps, because with unreadable records nothing would name the exception and an older helper would not know it. The price: after a crash, entries count again only when the old child is gone.
- **Its own resolver entry and journal record.** The entry of a VPN is tied to the VPN's DNS servers, their routes and their guards; none of that fits a server on loopback.
- **"No such name" for names below an entry.** Silence would make programs wait. The price is that real names below it do not work, so the editor says it.
- **A block in `/etc/hosts` stays the second choice** if M1 stops the answerer. It then needs a clean-up at the helper's start and an answer to the crash, which the user asked for.

## Open questions

- Whether programs with their own DNS, browsers first, follow an entry. To be measured and written into the guide.
