# Lizenzen der Bestandteile Dritter / Third-party licenses

FormPly3D Sync hat keine fremden Go-Module. In die Programme `formply-sync` und
`formply-sync-cli` wird aber die **Standardbibliothek von Go** einkompiliert; ihre Lizenz
folgt unten. Die Statusseite nutzt die Systemschriften des Geräts, auf dem sie geöffnet
wird, und lädt nichts von außen.

FormPly3D Sync has no third-party Go modules. The **Go standard library** is compiled into
`formply-sync` and `formply-sync-cli`; its licence follows below. The status page uses the
system fonts of the device it is opened on and loads nothing from outside.

**Docker-Image:** Es baut auf `gcr.io/distroless/static-debian12` auf. Dessen Debian-Pakete
(u. a. base-files, ca-certificates, netbase, tzdata) bringen ihre Lizenzen im Image unter
`/usr/share/doc/<paket>/copyright` mit. Diese Datei liegt im Image unter
`/usr/share/doc/formply3d-sync/`.

**Docker image:** it is based on `gcr.io/distroless/static-debian12`. Its Debian packages
(among them base-files, ca-certificates, netbase, tzdata) carry their licences inside the
image under `/usr/share/doc/<package>/copyright`. This file is in the image under
`/usr/share/doc/formply3d-sync/`.

## Go (Standardbibliothek / standard library)

Quelle / Source: https://go.dev  
Lizenz / Licence: BSD-3-Clause

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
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

*PATENTS:*

```text
Additional IP Rights Grant (Patents)

"This implementation" means the copyrightable works distributed by
Google as part of the Go project.

Google hereby grants to You a perpetual, worldwide, non-exclusive,
no-charge, royalty-free, irrevocable (except as stated in this section)
patent license to make, have made, use, offer to sell, sell, import,
transfer and otherwise run, modify and propagate the contents of this
implementation of Go, where such license applies only to those patent
claims, both currently owned or controlled by Google and acquired in
the future, licensable by Google that are necessarily infringed by this
implementation of Go.  This grant does not include claims that would be
infringed only as a consequence of further modification of this
implementation.  If you or your agent or exclusive licensee institute or
order or agree to the institution of patent litigation against any
entity (including a cross-claim or counterclaim in a lawsuit) alleging
that this implementation of Go or any code incorporated within this
implementation of Go constitutes direct or contributory patent
infringement, or inducement of patent infringement, then any patent
rights granted to you under this License for this implementation of Go
shall terminate as of the date such litigation is filed.
```
