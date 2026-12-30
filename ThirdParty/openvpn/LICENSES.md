# Third-party components of the OpenVPN runner

The OpenVPN engine (PRD #125) is not finished. No released app contains the runner or any component below. This file and [licenses/](licenses) are what must ship with the runner when it does.

`Scripts/build-openvpn.sh` builds the components from the pinned sources in [stack.pins](stack.pins). It compares every licence text with the file in the pinned archive and fails on a difference. It also fails if a file of the OpenVPN library that goes into the program has terms not named here.

| Component | Version | Licence | Texts |
|---|---|---|---|
| OpenVPN 3 Core (client library) | 3.11.9 | MPL-2.0, chosen from "MPL-2.0 or AGPL-3.0-only" | `licenses/openvpn3/LICENSE.md`, `licenses/openvpn3/LICENSES/MPL-2.0.txt` |
| Unicode conversion, in OpenVPN 3 Core | as shipped | Unicode's notice for ConvertUTF | `licenses/openvpn3/LICENSES/LicenseRef-Unicode-CVTUTF.txt` |
| HTTP helper files from Asio's examples, in OpenVPN 3 Core | as shipped | BSL-1.0 and MPL-2.0 | `licenses/asio/asio/LICENSE_1_0.txt` |
| OpenSSL (libraries only) | 3.5.10 | Apache-2.0 | `licenses/openssl/LICENSE.txt` |
| Asio (headers only) | 1.24.0 | BSL-1.0 | `licenses/asio/asio/COPYING`, `licenses/asio/asio/LICENSE_1_0.txt` |
| LZ4 (library only) | 1.12.0 | BSD-2-Clause | `licenses/lz4/lib/LICENSE` |

OpenVPN 3 Core: Copyright (C) 2012- OpenVPN Inc. The source code of the exact version is at the address in [stack.pins](stack.pins), and it is used without changes.

"OpenVPN" is a trademark of OpenVPN Inc. Zeo is not affiliated with OpenVPN Inc. and uses the name only for the protocol and the file type.

The runner's tests use a server built from OpenVPN 2.5 (GPL-2.0) and LZO (GPL-2.0-or-later). `Packages/OpenVPNRunner/TestServer/build.sh` downloads and builds it on the machine that runs the tests. It is never shipped, and none of its code is in this repository.
