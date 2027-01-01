# Approve a VPN's names

After you connect a VPN, Zeo can say "Names wait for your approval". This page explains the question and helps you answer it. You do not need to know anything about networks.

Until you approve them, Zeo does not use a VPN's names. This window has not been used with a real VPN yet.

## What Zeo asks

Computers find each other by number. People use names, such as `intranet.example.com`. A **DNS server** is the phone book between the two: your Mac gives it a name and gets the number back.

The internal names of a company or school are usually only in its own phone book. So the VPN tells Zeo two things: which DNS servers to ask, and for which names. Zeo does not follow that by itself. It asks you first, because whoever answers for a name decides where your Mac goes when you use it.

## How to answer

1. Connect the VPN and open its page in the main window.
2. Under **Names and DNS servers**, choose **Review…**.
3. Read the whole list. Your yes counts for everything in it. A name stands for everything under it too: `example.com` also covers `intranet.example.com` and `mail.example.com`.
4. Decide:
   - **All names belong to the organization that runs this VPN, or you added them yourself, and nothing else in the list surprises you:** choose **Approve…**.
   - **You see any other name, for example your bank, your mail provider or a shop:** choose **Cancel** and ask the people who run the VPN.
   - **A DNS server, VPN server or key is not what you expect:** choose **Cancel** and ask them too, even if all names look right.
   - **You are not sure:** choose **Cancel**. Nothing breaks, and you can come back later.
5. macOS asks you to confirm that it is you, with Touch ID, your Mac password or another way it offers. Zeo never sees your Mac password.
6. The names start at once if the connection allows it. If not, the page says why and what to do: reconnect the VPN, approve again, or disconnect another VPN that uses the same names. If you saved other routes, names or DNS servers for this VPN since it connected, the page says so instead: the next connection uses the new settings and may ask for another approval. A VPN that you reconnect may ask you to sign in again.
7. Look at **Names resolved by this VPN** on its page. It says whether that worked, and what was left out and why. For example, another connected VPN can already use the same name.

You can hardly tell from looking at them whether DNS servers and keys are right. The safe way is to ask the people who run the VPN to compare the list with theirs. Reach them in a way you already know, such as the phone number of your IT team, and not through a message that asked you to approve.

### When two VPNs want the same names

A name belongs to one VPN at a time. If another connected VPN already has a name, or one above or below it, the VPN that connects later leaves out that name and uses its others. Its page names each one that was left out. Names have an order: `example.com` is above `a.example.com`.

- **The first VPN has `example.com`, the later one wants `a.example.com`:** the first VPN's `example.com` already covers `a.example.com`, so the later one adds nothing for it.
- **The first VPN has `a.example.com`, the later one wants `example.com`:** all of `example.com` is left out of the later one, so neither VPN answers for `b.example.com`. Your Mac's other DNS settings decide where it looks that name up, and it may not find it.

If a name is missing, disconnect the other VPN and reconnect this one. The name does not come back by itself when the other VPN disconnects. If you connect two VPNs at the same time, the one that is ready first keeps the name, and that can be a different one each time. To decide it yourself, wait until the first one is connected.

## What your yes covers

- **These names, at these DNS servers.** While this VPN is connected, your Mac asks them about these names and everything under them. They can see which of these names you look up.
- **This VPN only,** with the VPN servers and keys in the list. A key is how Zeo recognizes the right server.
- **Until you take it back.** There is no end date, and you do not have to approve again at each connection.

For a short moment while a VPN connects or drops, one of its names can still go to your normal DNS server. That server then sees the name you looked up.

It does not cover any other name. Those are still looked up the way they were before. It also does not decide which traffic goes through the VPN; that is the job of the VPN's routes.

## When Zeo asks again, and what "New" means

Zeo asks again when:

- the VPN's own list of names or DNS servers is not the one you approved, even if it only became shorter;
- you added a name yourself, or set other DNS servers for this VPN;
- the VPN uses a server or key that was not in the list;
- you took your approval back.

Until you answer, some names can stop working. If the VPN's own list, a DNS server, the VPN server or its key is not the approved one, Zeo does not use this VPN's DNS servers at all, also not for names you approved before. Your Mac then looks these names up in its normal phone book, which often does not have them. If only a name that you added is new, Zeo leaves out that name and uses the others.

An approval that an administrator gave with a command has an end date. Zeo then shows **Review…** although the names work, so that they do not stop on that date.

The window then marks with **New** what was in none of your earlier approvals of this VPN, and puts it first in its part of the list. "New" does not mean bad. It means: look here. Above the list Zeo says where it comes from:

- **"The profile of this VPN has…"** It is in the settings of this VPN on your Mac. If you did not add or trust it, choose Cancel.
- **"This connection asks for…"** It is not in those settings now. If you did not expect it, ask the people who run the VPN first.

At the first question, and after you took your approval back, nothing is marked: there is no earlier approval to compare with.

If the list has a part **Approved now, but not in this list**, the VPN no longer asks for those names. They can stop working after you approve. The window says how to keep them.

## Take it back

On the VPN's page, under **Names and DNS servers**, choose **Take Back…** and confirm. Every approval of this VPN ends, and Zeo stops using its names, also while it is connected. The VPN itself stays connected.

If the page then shows one of these, it is not finished yet:

- **"The helper did not confirm that the approval is gone."** The approval may still count. Choose **Take Back Again**.
- **"The approval is gone. The helper has not confirmed yet that the names are gone too."** Your Mac may still use the VPN's DNS servers. Choose **Check Again** until the message is gone.

To use the names again, approve them again and reconnect the VPN.

To see what you approved, open **What you approved** in the same place.

**Before you go back to an older version of Zeo:** a version from before this window cannot use an approval that you gave only here, and does not know that you took one back. Your Mac then looks these names up in its normal phone book. If an administrator approved names of this VPN with a command and that version can use such an approval, it can count again there, also if you took it back here: as long as it is still there, has not reached its end date and fits the connection. To end it for that version too, ask the administrator to take it back.

## What works without it

If you have not approved anything yet:

- The VPN connects and stays connected.
- What you open by its number, such as `192.0.2.10`, can work if the VPN has a route to it.
- The VPN's internal names usually do not work. Your Mac looks them up in its normal phone book, which often does not have them. A browser then says that it cannot find the server.
- The rest of the internet and your other VPNs work as before.

## If something is not as described

- **There is no Review… button.** The VPN is not connected, it asks for no names, or you approved them already. The page shows what you approved. If the page says that the names or DNS servers changed while the VPN reconnected, disconnect the VPN and connect it again; then the button is there.
- **You approved, and the names do not work.** Look at the VPN's page first: under **Names and DNS servers** it says what to do, and **Names resolved by this VPN** says what was left out and why. If the page says nothing about it, disconnect the VPN and connect it again.
- **Zeo asks again although the names are the same.** The VPN probably used a server or key that you have not approved yet, or its list became shorter. Look for "New" in the list. If nothing is marked, the window says that all of it is in earlier approvals of yours, and you can approve it once more.
- **You see "Your Mac account has no password".** macOS cannot confirm that it is you without one. Set one in System Settings, then try again.
- **You used your own DNS setup for these names until now.** See [Replacing your own DNS setup](replacing-other-dns.md).

The `zeovpn` command line tool cannot approve names. Only you can, in the window.
