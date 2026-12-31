# Replacing your own DNS setup

Many people reach the names of a VPN with their own setup: a DNS forwarder on the Mac, files in `/etc/resolver`, or a script that rewrites the DNS settings after each connect. Zeo VPN Bar can take over that work for its own VPNs. This guide moves you from the one to the other, and back.

**This needs a build that includes the helper, and your approval of the VPN's names.** A build without the helper cannot connect. Keep copies of your own setup until the names have worked through Zeo for some days.

The examples use `office.example` for a VPN's name, `192.0.2.53` for its DNS server and `203.0.113.0/24` for its range. Use your own values.

## What Zeo does and does not do

- For each connected VPN it adds the VPN's routes, except those it must leave out. After your approval it also adds an entry that sends only the VPN's own names to the VPN's DNS servers. Everything else uses your Mac's normal DNS. A VPN can be connected while some of its routes are left out or its names are not in use; its page then says so.
- When the VPN disconnects it removes what it added.
- For a short moment while a VPN connects or drops, one of its names can still go to your normal DNS server. That server then sees the name you looked up.
- It does not change the DNS servers of your Wi-Fi or Ethernet, and it does not touch files, entries or routes of other programs.
- It does not replace a forwarder's other work, such as names of your home network, a list of blocked names or your own host names. Keep the forwarder if you need that, without its rules for the VPN's names.

## 1. Write down what you have

Do this while your own setup works and the VPN is connected the old way:

```bash
mkdir -p ~/dns-backup
scutil --dns > ~/dns-backup/dns-before.txt
netstat -rn -f inet > ~/dns-backup/routes-before.txt
ls -l /etc/resolver
networksetup -listallnetworkservices
networksetup -getdnsservers "Wi-Fi"
```

Repeat the last command for each network service you use. "There aren't any DNS Servers set" means that the service takes its servers from the network, which is the normal case.

Put copies of the forwarder's configuration, of your scripts and of the files in `/etc/resolver` in the same folder. All of these can hold internal names and addresses. Do not post them.

## 2. Stop your own setup

This switches your own setup off, but deletes nothing: with the copies from step 1 you can [go back](#going-back) at any time. Until step 3 is done, the VPN's names do not work, so choose a moment when you can do without them.

Keep this order, so that your Mac always has a DNS server that answers.

1. Disconnect the VPN in the old program.
2. Stop whatever rewrites DNS settings: a script, a launch agent, or a setting of the old VPN program. If it still runs, it undoes the next steps.
3. Decide whether you still need the forwarder for other names.
   - **You do.** Keep it and the DNS servers as they are, only remove its rules for the VPN's names, and go on with step 4.
   - **You do not.** Give each network service its normal servers back. `Empty` means "from the network":

     ```bash
     sudo networksetup -setdnsservers "Wi-Fi" Empty
     ```

     If a service had fixed servers before you set up the forwarder, enter those instead.
4. Move your own files for the VPN's names out of `/etc/resolver`. Move only files that you or your setup created:

   ```bash
   sudo mv /etc/resolver/office.example ~/dns-backup/
   ```

5. If you do not need the forwarder any more, stop it and the service that starts it again. How depends on how you installed it.

Check that normal names work before you go on:

```bash
scutil --dns
dscacheutil -q host -a name www.example.org
```

The name must give an address. If you stopped the forwarder, `scutil --dns` must not list it any more: an address that begins with `127.` is this Mac itself.

## 3. Connect with Zeo and check

Connect one VPN, then look at its page. The first time, choose Review… under "Names and DNS servers"; [Approve a VPN's names](approve-names.md) helps you decide. Zeo lists every DNS server and name of this VPN; choose Approve… if they are right, and confirm with Touch ID, your Mac password or another way macOS offers. The names start at once if the connection allows it. If not, the page says why and what to do: reconnect the VPN, approve again, or disconnect another VPN that uses the same names.

Zeo asks again when the VPN asks for other names or DNS servers, or uses a server or key that you have not approved. An earlier approval is kept beside the new one. Take Back… on the same page ends all approvals of this VPN: the names stop working, and the VPN stays connected.

The page shows how many routes and names are in use, which ones the VPN asked for, and what Zeo left out and why.

```bash
scutil --dns
netstat -rn -f inet
dscacheutil -q host -a name server.office.example
```

- `scutil --dns` has an entry with `domain : office.example` and the VPN's DNS server, and no second entry for the same name.
- `netstat` shows `203.0.113` on the VPN's interface, for example `utun5`.
- The name gives an address inside the VPN.

`dig`, `host` and `nslookup` do not use these entries. They ask the Mac's normal DNS server, so they can say "not found" although apps find the name. Use `dscacheutil`, or ask the VPN's server directly: `dig @192.0.2.53 server.office.example`.

Compare with your notes from step 1. If a route or a name is missing now, your old setup may have added it by itself, Zeo may have left it out, or the VPN's names may not be in use yet, for example because the approval is missing. The VPN's page shows what Zeo knows about the last two. The page also lists other DNS settings for the same names. It does not read files in `/etc/resolver` that are links to files elsewhere, so check those yourself.

If the VPN's names still do not work after the approval, and the page gives no reason that you can correct, [go back](#going-back) to your own setup.

Connect your other VPNs one at a time and check each in the same way. Then disconnect them. The entries and routes of each must be gone, and `www.example.org` must still work.

Use Zeo for some days before you delete the copies.

## Going back

1. Disconnect all VPNs in Zeo and quit it.
2. Run `scutil --dns` and check that the entry that Zeo added, with the VPN's names and the VPN's DNS server, is gone. If it is not, see [Troubleshooting](troubleshooting.md) first.
3. Start the forwarder if you stopped it, and put its rules for the VPN's names back.
4. Put your files back: `sudo mv ~/dns-backup/office.example /etc/resolver/`
5. Set the DNS servers as you noted them: `sudo networksetup -setdnsservers "Wi-Fi"`, followed by the noted addresses, or by `Empty` for a service that had none.
6. Start your script or launch agent again, and connect the old way.

Do not run both for the same VPN at the same time. With two entries for the same name, Zeo does not control which of them macOS uses.
