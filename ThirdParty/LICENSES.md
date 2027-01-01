# Third-party components

The embedded runner (`Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner`) links against the components below as static libraries. `Scripts/build-openconnect.sh` builds them from the sources pinned in [openconnect-stack.pins](openconnect-stack.pins), for `arm64` and `x86_64`, and checks each archive's SHA-256 before use. Anyone can rebuild the stack and the runner from this repository, including against a modified copy of any LGPL component; that is the intended route for the LGPL relinking terms, and it needs a legal review before any release.

Some test builds also have an OpenVPN runner. They carry its list as `openvpn/LICENSES.md` beside this file; an app without that runner does not have it.

The licence texts are in [licenses/](licenses), one directory per archive, each file at its path inside the archive. The build compares every text with the file in the pinned archive and fails on a difference. The app bundle carries this file and the texts in `Contents/Resources/ThirdPartyLicenses/`.

| Component | Version | Source | SHA-256 | Licence | Texts |
|---|---|---|---|---|---|
| OpenConnect (library only) | 9.21 | https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz | `5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58` | LGPL-2.1-only | `licenses/openconnect/COPYING.LGPL` |
| json-parser, built into OpenConnect (`--with-builtin-json`) | as shipped in OpenConnect 9.21 | same archive, `json/` | same archive | BSD-2-Clause | `licenses/openconnect/json/LICENSE` |
| LZO 1x decompression (`lzo.c`, from FFmpeg, © 2006 Reimar Doeffinger), built into OpenConnect | as shipped in OpenConnect 9.21 | same archive, `lzo.c` | same archive | LGPL-2.1-or-later | `licenses/openconnect/COPYING.LGPL` |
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

## Copyright notices

The holders named in the C and assembly files of each library's source folders in the pinned archives (Windows and Java files left out), each with the earliest and latest year named for them. The folders hold more than the program is built from, and the files themselves carry the full notices.

- OpenConnect: © 1999-2008 Novell, Inc; © 2006 Reimar Doeffinger; © 2007-2010 Nathan C. Myers; © 2007 Red Hat, Inc.; © 2008-2016 Intel Corporation; © 2008-2015 Microsoft Corp; © 2008 Nick Andrew; © 2012-2014 Kevin Cernekee; © 2013 John Morrissey; © 2015-2021 David Woodhouse, Daniel Lenski; © 2015 Mirko Pasqualetti; © 2016-2022 Daniel Lenski; © 2016-2022 David Woodhouse; © 2017-2018 Fraunhofer SIT sponsored by Infineon Technologies AG; © 2017-2018 James Bottomley.
- GnuTLS, with the parts built into it: © 1995-2026 Free Software Foundation, Inc.; © 1995-2022 Jean-loup Gailly and Mark Adler; © 2000-2001 Markus Friedl; © 2000-2013 Niels Möller; © 2002 Andrew McDonald; © 2008 Alexander von Gernler; © 2008-2012 Intel Corporation; © 2008 Joe Orton; © 2009-2012 Aleksey Kravchenko; © 2011-2016 Andy Polyakov; © 2011 Bardenheuer GmbH, Munich and Bundesdruckerei GmbH, Berlin; © 2012 INRIA Paris-Rocquencourt; © 2012-2018 Nikos Mavrogiannopoulos; © 2012 Nikos Mavrogiannopoulos, Niels Möller; © 2013 Frank Morgner; © 2013 Google Inc.; © 2013-2025 Red Hat, Inc.; © 2015-2018 Dmitry Eremin-Solenikov; © 2015-2016 Dyalog Ltd; © 2016-2018 ARPA2 project; © 2017-2018 Fraunhofer SIT sponsored by Infineon Technologies AG; © 2017 Stephan Mueller; © 2017 Tim Rühsen; © 2018-2021 David Woodhouse; © 2022-2025 The crypto-auditing developers; © 2022 Tobias Heider; © 2025-2026 David Dudas.
- nettle and hogweed: © 1987-2020 Free Software Foundation, Inc.; © 1992 Dana L. How; © 1998-2001 FSF, Ray Dassen, Niels Möller; © 1998 Ross Anderson, Eli Biham, Lars Knudsen; © 1998-2015 Solar Designer; © 1999 J.H.M. Dassen; © 1999 Ruud de Rooij; © 2000-2005 Rafael R. Sevilla, Niels Möller; © 2001-2024 Niels Möller; © 2001-2012 Niels Möller, Nikos Mavrogiannopoulos; © 2001-2004 Peter Gutmann, Andrew Kuchling, Niels Möller; © 2002 Dan Egnor, Niels Möller; © 2002 Niels Möller, Dan Egnor; © 2002-2014 Niels Möller, Magnus Holmgren; © 2003 Niels Möller, Andreas Sigfridsson; © 2003 Niels Möller, Marcus Comstedt; © 2003-2017 Nikos Mavrogiannopoulos; © 2004-2023 Simon Josefsson; © 2006-2007 NTT; © 2009-2012 Aleksey Kravchenko; © 2011 Andres Mejia; © 2011 Daniel Kahn Gillmor; © 2011 Katholieke Universiteit Leuven; © 2012-2013 Andrew M.; © 2012 Nikos Mavrogiannopoulos, Niels Möller; © 2012 Simon Josefsson, Niels Möller; © 2013-2014 Joachim Strömbergson; © 2013-2022 Red Hat, Inc.; © 2014 Exegin Technologies Limited; © 2014 Owen Kirby; © 2015 Amos Jeffries, Niels Möller; © 2015-2020 Dmitry Eremin-Solenikov; © 2017-2024 Daiki Ueno; © 2017 Jia Zhang; © 2019 Wim Lewis; © 2020 Dmitry Baryshkov; © 2020-2023 Mamone Tarsha; © 2020 Niels Möller and Mamone Tarsha; © 2020 Niels Möller and Torbjörn Granlund; © 2020 Stephen R. van den Berg; © 2021 Michael Weiser; © 2021-2024 Nicolas Mora; © 2021-2022 Tianjia Zhang; © 2022 Zoltan Fridrich.
- GMP: © 1991-2022 Free Software Foundation, Inc.
- libtasn1: © 1984-2026 Free Software Foundation, Inc.
- CRYPTOGAMS assembly: the files for macOS in GnuTLS `lib/accelerated/` carry their own BSD-style notices, reproduced below for one of them. Which notices must ship with the program has not been checked file by file.
- json-parser, inih and crypto-auditing: in their licence texts.

The notice at the head of `lib/accelerated/aarch64/macosx/sha256-armv8.s`:

```text
Copyright (c) 2011-2016, Andy Polyakov <appro@openssl.org>
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

    * Redistributions of source code must retain copyright notices,
     this list of conditions and the following disclaimer.

    * Redistributions in binary form must reproduce the above
     copyright notice, this list of conditions and the following
     disclaimer in the documentation and/or other materials
     provided with the distribution.

    * Neither the name of the Andy Polyakov nor the names of its
     copyright holder and contributors may be used to endorse or
     promote products derived from this software without specific
     prior written permission.

ALTERNATIVELY, provided that this notice is retained in full, this
product may be distributed under the terms of the GNU General Public
License (GPL), in which case the provisions of the GPL apply INSTEAD OF
those given above.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDER AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
