# Third-party components of the OpenVPN runner

The OpenVPN engine (PRD #125) is not finished. No released app contains the runner or any component below. A test build that has the runner also has this folder, in `Contents/Resources/ThirdPartyLicenses/openvpn`. `Scripts/verify-app-bundle.sh` fails if a build with the runner lacks a part of it, and if any other build has the library or its OpenSSL.

`Scripts/build-openvpn.sh` builds the components from the pinned sources in [stack.pins](stack.pins). It compares every licence text and notice with the pinned archive and fails on a difference. It also fails if a file of the OpenVPN library that goes into the program, has terms not named here, or if a file of OpenSSL for this system has a further licence text in the usual words that is not in `notices/`. A new release still needs a look by a person.

| Component | Version | Licence | Texts |
|---|---|---|---|
| OpenVPN 3 Core (client library) | 3.11.9 | MPL-2.0, chosen from "MPL-2.0 or AGPL-3.0-only" | `licenses/openvpn3/LICENSE.md`, `licenses/openvpn3/LICENSES/MPL-2.0.txt` |
| Unicode conversion, in OpenVPN 3 Core | as shipped | Unicode's notice for ConvertUTF | `licenses/openvpn3/LICENSES/LicenseRef-Unicode-CVTUTF.txt` |
| HTTP helper files from Asio's examples, in OpenVPN 3 Core | as shipped | BSL-1.0 and MPL-2.0 | `licenses/asio/asio/LICENSE_1_0.txt` |
| OpenSSL (libraries only) | 3.5.10 | Apache-2.0 | `licenses/openssl/LICENSE.txt` |
| Directory reader by Richard Levitte, in OpenSSL | as shipped | Apache-2.0 or BSD-2-Clause; the BSD text ships, too | `notices/openssl/crypto/LPdir_unix.c.txt`, `notices/openssl/include/internal/o_dir.h.txt` |
| Proxy certificate extensions by Kungliga Tekniska Högskolan, in OpenSSL | as shipped | Apache-2.0 or BSD-3-Clause; the BSD text ships, too | `notices/openssl/crypto/x509/v3_pci.c.txt` (the same in `v3_pcia.c`) |
| SEED cipher by KISA, in OpenSSL | as shipped | Apache-2.0, with KISA's own BSD-style text in the files | `notices/openssl/crypto/seed/seed.c.txt`, `notices/openssl/include/openssl/seed.h.txt` |
| Asio (headers only) | 1.24.0 | BSL-1.0 | `licenses/asio/asio/COPYING`, `licenses/asio/asio/LICENSE_1_0.txt` |
| LZ4 (library only) | 1.12.0 | BSD-2-Clause | `licenses/lz4/lib/LICENSE` |

## Where to get the source code

OpenVPN 3 Core: Copyright (C) 2012- OpenVPN Inc. Its files are under the Mozilla Public License 2.0. Zeo uses release 3.11.9 without changes. The source code of exactly this version is free at:

- <https://github.com/OpenVPN/openvpn3/archive/refs/tags/release/3.11.9.tar.gz> (SHA-256 `18cff8ea50407d0c48aa4826d118ac6bd9a5a932bf21aff8874ecf769b395bbe`)
- or commit `268396ca6762d0fbc29f3a5fa619765c3a664fa1` of <https://github.com/OpenVPN/openvpn3>

[stack.pins](stack.pins) has the addresses and SHA-256 values of the other components.

## Name

"OpenVPN" is a trademark of OpenVPN Inc. Zeo is not affiliated with OpenVPN Inc. and uses the name only for the protocol and the file type.

## Only for tests

The runner's tests use a server built from OpenVPN 2.5 (GPL-2.0) and LZO (GPL-2.0-or-later). `Packages/OpenVPNRunner/TestServer/build.sh` downloads and builds it on the machine that runs the tests. It is never shipped, and none of its code is in this repository.
