# Build Zeo with your own Apple account

There is no ready download of Zeo VPN Bar yet. To use it for real connections, you build it on your own Mac and sign it with your own Apple account. A free account should be enough; a brand-new one has not been tried.

What was tried, on 30 December 2026: steps 1 to 4 in a fresh copy of the source, with a new app identifier and the project's own Apple account. The app was built, and its signatures were checked: its helper accepts it, and the helper of the project's own build refuses it. **Not tried yet: another Apple account, a Mac that Apple does not know yet, and installing or using an app with its own identifier.** Steps that rest on Apple's documentation or on our reading of the code are marked "not tried". If one of them fails, please open an issue.

## Know this first

- **A free Apple account means building again every 7 days.** Apple's permission for the app (its provisioning profile) then ends, and macOS no longer starts the app. See [Every 7 days, and to update](#every-7-days-and-to-update).
- **The app is for the Mac that built it.** Do not pass it on to others.
- **One Zeo per Mac.** The helper's name, the profile folder and the folder for the `zeovpn` tool are the same in every build. Do not run two copies.
- **The app applies the VPN's routes that pass its checks. It uses the VPN's names only after you have approved them:** connect the VPN and choose Review… on its page. Zeo asks again when the names, the DNS servers, the VPN server or its key change. See [Approve a VPN's names](approve-names.md). Until then names are looked up with the DNS that your Mac already uses, which may not know the VPN's internal names. Routes and DNS servers of your own are in the editor; see [Usage](usage.md#profiles).
- **Not fully tested yet:** the code that installs a VPN's routes and uses its names is now in every build. The root tests of this version have not run yet, and nobody has approved a real VPN's names in the app yet.
- **The helper runs as root.** Read what you build, and build only commits from this repository's `main` branch.

## What you need

- everything under [Requirements](installation.md#requirements): Xcode, `devbox`, and Rosetta 2 on Apple Silicon
- an Apple account, added in Xcode under Settings > Accounts
- an Apple Development certificate: in the same place, Manage Certificates, then add "Apple Development"
- an administrator's password on this Mac, to approve the helper

## 1. Get the source

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
devbox install
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
```

The last line holds only for this Terminal window. In a new one, go to the folder with `cd` and run it again before any `task` command below.

## 2. Name your team and your app

All your own values go into one file, which Git ignores:

```bash
cp Configurations/LocalSigning.xcconfig.example Configurations/LocalSigning.xcconfig
```

Edit `Configurations/LocalSigning.xcconfig` so that it has these three lines. In the example the third one is switched off; remove the `//` in front of it.

```
DEVELOPMENT_TEAM = ABCDE12345
ZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555
ZEO_APP_BUNDLE_IDENTIFIER = com.example.my-zeo
```

- `DEVELOPMENT_TEAM` is your team's 10 characters. The first command lists your certificates. Put the full name of the one you want to use into the second command; it shows the team after `OU=`. The characters in brackets after your name are a different number. If you are in more than one team, take the certificate of the team that shall own the app.

  ```bash
  security find-identity -v -p codesigning
  security find-certificate -c "Apple Development: Your Name (XXXXXXXXXX)" -p | openssl x509 -noout -subject
  ```

- `ZEO_APP_PROVISIONING_PROFILE` can keep the example value for now. Step 3 fills it in.
- `ZEO_APP_BUNDLE_IDENTIFIER` is the name of your app at Apple. Choose one that nobody else uses, for example your own domain backwards. Allowed are letters, digits, hyphens and dots, in two parts or more. Names that begin with `io.github.vtmocanu.zeo-vpn-bar` belong to this project. Keep your choice: with a free account Apple limits how many names you can register.

Only the app gets your identifier. The helper, the OpenConnect runner and the `zeovpn` tool keep their names, because they need no permission from Apple. The checks between them are the same as in the project's own builds: your helper accepts only an app with exactly your identifier, signed by your team, and your app accepts only a helper signed by your team.

## 3. Get the permission from Apple

```bash
task app:renew-profile UPDATE=1
```

Xcode asks Apple for the profile, and the task writes its number into your file. This was tried with a new identifier on an account and a Mac that already worked. **The first profile of a new account has not been tried.** The task prints `Valid app profile` with a date. It is done only when it then prints `Updated ZEO_APP_PROVISIONING_PROFILE` and ends without an error; go on only after that. The log of its test build may still end with `BUILD FAILED` and `library 'openconnect' not found`. That is expected: OpenConnect is only built in step 4.

If it finds no valid profile, look into `.build/profile-renewal/xcodebuild.log`. Apple may not know this Mac yet. This command asks Xcode to register it with your account (not tried). An error about a missing `.provisionprofile` file at its end is expected here; run the task above again after it.

```bash
xcodebuild -project ZeoVPNBar.xcodeproj -scheme ZeoVPNBar-SignedIntegration \
  -configuration Integration -destination 'platform=macOS' -derivedDataPath .build/register-mac \
  -allowProvisioningUpdates -allowProvisioningDeviceRegistration build
```

If the task still finds no valid profile, stop here: the next step cannot work without one. Please open an issue with the error message, but without your name, team and certificate details. Do not work around the checks.

## 4. Build

```bash
export ZEOVPN_LIVE_SHA="$(git rev-parse HEAD)"
export ZEOVPN_LIVE_RUN="run-$(date +%Y%m%d-%H%M)"
ZEOVPN_OPENVPN=0 task app:build-live
```

`ZEOVPN_OPENVPN=0` makes sure that you get the normal app, also if your shell has another value set. The first build takes longer, because it also builds OpenConnect. The task checks the signatures, the identifiers and the profile, and stops if one does not fit. The finished app is here:

```bash
open ".build/live-app/$ZEOVPN_LIVE_SHA/$ZEOVPN_LIVE_RUN/DerivedData/Build/Products/Integration"
```

## 5. Install

1. If a Zeo is already installed, [remove its helper first](#remove-the-helper).
2. Copy `ZeoVPNBar.app` to `/Applications` and open it.
3. In the main window, open Helper and choose Install Helper…. macOS asks an administrator to approve it in System Settings, under Login Items & Extensions.
4. Go back to the app. If the helper is shown as paused, choose Resume Helper. That is normal after an earlier helper was removed.

## Remove the helper

Do this before you replace the app, change its identifier or team, or delete it.

1. Disconnect every VPN in Zeo.
2. With the **old** app still in its place, open Helper and choose Remove Helper. If the app says that a cleanup is not finished, finish that first.
3. Check that the Helper page no longer shows a helper as installed.
4. Turn off "Open Zeo VPN Bar when I log in" if it is on, and quit the app.
5. Only now replace or delete the app.

If the old app is deleted first, its helper can stay registered with macOS and keep running. An app with another team or another identifier cannot work with that helper. That is so even if only the identifier is different and the team is the same: the helper then refuses the app. This is safe, but you only see a helper that does not answer. Put the old app back and remove its helper there. If the old app no longer starts because its 7 days are over, build it again with the same team and the same identifier first.

Removing the helper keeps its records in `/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper`.

## Build with a changed library

The runner links OpenConnect, GnuTLS, nettle, GMP and libtasn1 as static libraries that the build makes from source ([the list with versions and licences](../ThirdParty/LICENSES.md)). To use your own version of one of them, for example with a fix, you build from a commit of your own on top of `main`. Read your change as carefully as the code: what you build runs in part as the system administrator (root). These steps follow from the build script and have not been tried:

1. Pack your changed source again under the file name of the original, with the same top folder, for example `gnutls-3.8.13.tar.xz` with the folder `gnutls-3.8.13`. Leave the library's licence files as they are; the build compares them.
2. Keep your file somewhere of your own, and put a copy in `~/Library/Caches/zeo-vpn-bar/openconnect/sources/`, in place of the downloaded one, right before you build. Create the folder if it is not there yet. Every copy of the repository on your account shares this folder.
3. In [ThirdParty/openconnect-stack.pins](../ThirdParty/openconnect-stack.pins), replace the SHA-256 in that library's line with the one of your file (`shasum -a 256 FILE`). Leave the rest of the line.
4. Commit the change. The app is built from a commit, not from the files in your folder.
5. [Build](#4-build) and [install](#5-install) as above. A changed line makes the build build all the libraries again, which takes as long as the first build, unless it has built exactly this state before.
6. Delete your copy from that folder, so that a build of the unchanged source downloads the original again.

When the file in that folder does not match the line, a build that needs it deletes it and stops; that also happens to your file when you build an unchanged copy of the repository. When the folder has no file of that name, the build downloads the original, which does not match your line.

## Every 7 days, and to update

Remove the helper **before** the 7 days end, while the app still starts. Step 3 shows the date. Then:

```bash
cd zeo-vpn-bar              # the folder from step 1
git pull --ff-only          # only if you want the newest version
devbox install              # only after git pull
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
task app:renew-profile UPDATE=1
```

Build again as in step 4 and install as in step 5. Your VPN profiles stay. Saved passwords stay too, as long as the team, the identifier and the prefix that Apple puts before the identifier in the profile stay the same. That is the normal case.

### Going back to an older version

This follows from the code and has not been tried. Do steps 1 to 4 while the **newer** version is still installed:

1. In every VPN, remove what the older version cannot read: added routes, names and DNS servers, and a switch for the VPN's own routes or names that is off (switch it on again). If the older version cannot leave out single routes either, switch all of them on too. See [Usage](usage.md#profiles). Otherwise the older version lists that VPN under ["Needs a newer version"](troubleshooting.md#a-vpn-is-listed-under-needs-a-newer-version) or, if it is from before that list, can read none of your VPNs.
2. Know what happens to your checks: if one of them needs the newer version, an older one may run none of them. It keeps the file, so they are back after an update.
3. If you approved a VPN's names, read [what an older version makes of that](approve-names.md#take-it-back).
4. Disconnect every VPN and [remove the helper](#remove-the-helper). If the app says that a cleanup is not finished, finish it first: while records of a connection are left, an older helper can refuse all of its records.
5. Build the older version as in step 4 above, and install it as in step 5.

If the older version was built without the code for routes and names, the settings for them that it can read are kept and have no effect there.

## When you change the identifier or the team

[Remove the helper](#remove-the-helper) with the old app first. After that (not tried):

- Your VPN profiles are still there.
- Your saved passwords are not. macOS ties them to the identifier and the team, so you type them again.
- macOS may ask again to approve the helper.
