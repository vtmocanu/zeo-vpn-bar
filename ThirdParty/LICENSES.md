# Third-party components

The runner target (`Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner`) links against the components below as static libraries. Until the runner calls into OpenConnect (PRD #3 M3), the linker takes none of their code into it; the stack build's own self-test links and runs them for both architectures. `Scripts/build-openconnect.sh` builds them from the sources pinned in [openconnect-stack.pins](openconnect-stack.pins), for `arm64` and `x86_64`, and checks each archive's SHA-256 before use. Anyone can rebuild the stack and the runner from this repository, including against a modified copy of any LGPL component; that is the intended route for the LGPL relinking terms, and it needs a legal review before any release.

The licence texts are in [licenses/](licenses), one directory per archive, each file at its path inside the archive. The build compares every text with the file in the pinned archive and fails on a difference. The app bundle carries this file and the texts in `Contents/Resources/ThirdPartyLicenses/`.

| Component | Version | Source | SHA-256 | Licence | Texts |
|---|---|---|---|---|---|
| OpenConnect (library only) | 9.21 | https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz | `5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58` | LGPL-2.1-only | `licenses/openconnect/COPYING.LGPL` |
| json-parser, built into OpenConnect (`--with-builtin-json`) | as shipped in OpenConnect 9.21 | same archive, `json/` | same archive | BSD-2-Clause | `licenses/openconnect/json/LICENSE` |
| GnuTLS (library only) | 3.8.13 | https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/gnutls-3.8.13.tar.xz | `ffed8ec1bf09c2426d4f14aae377de4753b53e537d685e604e99a8b16ca9c97e` | LGPL-2.1-or-later | `licenses/gnutls/COPYING.LESSERv2` |
| libunistring subset, built into GnuTLS (`--with-included-unistring`) | as shipped in GnuTLS 3.8.13 | same archive, `lib/unistring/` | same archive | LGPL-2.1-or-later | `licenses/gnutls/COPYING.LESSERv2` |
| inih, built into GnuTLS | as shipped in GnuTLS 3.8.13 | same archive, `lib/inih/` | same archive | BSD-3-Clause | `licenses/gnutls/lib/inih/LICENSE.txt` |
| crypto-auditing probe header, built into GnuTLS | as shipped in GnuTLS 3.8.13 | same archive, `lib/crau/` | same archive | MIT OR Unlicense (MIT text shipped) | `licenses/gnutls/lib/crau/LICENSE` |
| CRYPTOGAMS assembly, built into GnuTLS (x86_64 and aarch64 acceleration) | as shipped in GnuTLS 3.8.13 | same archive, `lib/accelerated/` | same archive | CRYPTOGAMS BSD-style licence, or GPL at the recipient's choice | `licenses/gnutls/lib/accelerated/x86/license.txt` |
| nettle and hogweed | 3.10.2 | https://ftp.gnu.org/gnu/nettle/nettle-3.10.2.tar.gz | `fe9ff51cb1f2abb5e65a6b8c10a92da0ab5ab6eaf26e7fc2b675c45f1fb519b5` | LGPL-3.0-or-later OR GPL-2.0-or-later | `licenses/nettle/COPYING.LESSERv3`, `COPYINGv3`, `COPYINGv2` |
| GMP | 6.3.0 | https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz | `a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898` | LGPL-3.0-or-later OR GPL-2.0-or-later | `licenses/gmp/COPYING.LESSERv3`, `COPYINGv3`, `COPYINGv2` |
| libtasn1 (library only) | 4.21.0 | https://ftp.gnu.org/gnu/libtasn1/libtasn1-4.21.0.tar.gz | `1d8a444a223cc5464240777346e125de51d8e6abf0b8bac742ac84609167dc87` | LGPL-2.1-or-later | `licenses/libtasn1/COPYING.LESSERv2` |

The LGPL-3.0 texts incorporate the GPL-3.0 by reference, so `COPYINGv3` ships beside each `COPYING.LESSERv3`.

Not bundled: `libxml2`, `zlib` and `libiconv` are the macOS system libraries, linked dynamically from the SDK.
