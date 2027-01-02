<p align="center">
  <img src="docs/img/formply3d-sync-lockup-light.svg" alt="FormPly3D Sync" width="420">
</p>

<h1 align="center">FormPly3D Sync</h1>

<p align="center">🇩🇪 <b>Deutsch</b> | 🇬🇧 <a href="README.en.md">English</a></p>

<p align="center"><a href="https://www.FormPly3D.de">www.FormPly3D.de</a></p>

<p align="center"><a href="https://www.buymeacoffee.com/RetroPeter"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="60" width="217"></a></p>

**FormPly3D Sync** ist der selbst gehostete Sync-Server für
[FormPly3D](https://github.com/RetroPeter/FormPly3D), das parametrische CAD für Windows,
macOS, iPad und iPhone, und für [FormPly3D Vault](https://github.com/RetroPeter/FormPly3D-Vault), die Bibliothek für 3D-Druck-Dateien. Er gleicht
Designs und Modelle zwischen allen Geräten ab und läuft als kleiner Docker-Container auf
einem NAS, einem Heimserver oder einem Raspberry Pi.

> Alles wird auf deinen Geräten verschlüsselt, bevor es den Server erreicht.
> Der Server speichert nur Chiffrat: Weder er noch ein Admin kann es lesen.

<p align="center">
  <img src="docs/img/screenshot.png" alt="Die Übersicht von FormPly3D Sync mit Designs, gelöschten Designs und Vault-Dateien" width="900">
</p>

## Kanäle

Beide Apps nutzen dieselben Konten, dieselbe Sync-Passphrase und dieselbe Verschlüsselung,
halten ihre Daten aber in getrennten **Kanälen**:

| Kanal | App | Verlauf | Papierkorb |
|---|---|---|---|
| `design` | FormPly3D (Windows, Mac, iPad, iPhone, Android) | letzte 10 Fassungen | 60 Tage wiederherstellbar |
| `vault` | FormPly3D Vault | letzte 3 Fassungen | 60 Tage wiederherstellbar |

- Eine App sieht nur ihren eigenen Kanal: Änderungen, Live-Updates und Downloads
- Jedes Element bleibt in dem Kanal, in dem es angelegt wurde
- Der Kanal steht zusätzlich verschlüsselt in den Metadaten. So fällt den Apps auf, wenn
  ein Server ein Element in einen fremden Kanal verschiebt
- Apps ohne Kanal-Unterstützung landen automatisch im Kanal `design`
- Verlauf und Papierkorb des Vaults lassen sich über `FORMPLY_VAULT_KEEP_REVISIONS` und
  `FORMPLY_VAULT_TRASH_DAYS` ändern
- Liegt die Vault-Bibliothek selbst auf einer NAS (Netzlaufwerk), lädt der Vault **keine
  Dateien** auf den Server, damit nichts doppelt gespeichert wird. Tags, Notizen & Co. teilen
  die PCs dann direkt über den Bibliotheksordner. Der Server wird nur für Bibliotheken
  gebraucht, die lokal auf jedem PC liegen

## Funktionen

- **Ende-zu-Ende-verschlüsselt:** Inhalte, Dateinamen und Ordner werden auf dem Gerät mit
  AES-256-GCM verschlüsselt. Der Schlüssel entsteht aus der Sync-Passphrase, die nur ihr kennt
- **Weboberfläche:** Ersteinrichtung des Admin-Kontos, Übersicht mit Speicher und Geräten,
  Server-Adresse und Fingerabdruck zum Kopieren, eigenes Passwort ändern; hell oder dunkel,
  umschaltbar oben rechts (die Wahl bleibt im Browser gespeichert)
- **Kontenverwaltung für Admins:** Konten anlegen, Passwörter setzen, Admin-Rechte geben oder
  entziehen, Sync-Passphrase zurücksetzen, Konten löschen, Geräte jedes Kontos sperren
- **Zwei Apps, ein Konto:** FormPly3D gleicht Designs (`.formply`), 3D-Modelle (STEP, IGES,
  STL, 3MF, OBJ, glTF) und DXF ab, FormPly3D Vault die ganze Modellbibliothek samt Vorschauen,
  Fotos und Anleitungen. Beide in getrennten [Kanälen](#kanäle)
- **Papierkorb für Designs und Vault:** Gelöschte Designs und Vault-Dateien bleiben 60 Tage
  wiederherstellbar, danach räumt der Server sie selbst auf. Versehentlich gelöschte Designs
  holt ihr in der Weboberfläche unter „Gelöschte Designs“ zurück; beim nächsten Abgleich
  kommen sie wieder auf die Geräte. Beide Papierkörbe lassen sich dort auch sofort leeren
- **Vault-Daten leeren:** Liegt die Bibliothek inzwischen auf einer NAS, entfernt ein Knopf in
  der Weboberfläche alle Vault-Dateien des Kontos vom Server. Die Dateien auf den Geräten und
  die FormPly3D-Designs bleiben
- **Kein Datenverlust bei Konflikten:** Wurde dieselbe Datei auf zwei Geräten geändert, bleiben
  beide Fassungen erhalten
- **Live-Abgleich und Verlauf:** Geräte erfahren Änderungen sofort. Die letzten 10 Fassungen
  jedes Designs und die letzten 3 jeder Vault-Datei bleiben verschlüsselt auf dem Server
- **Auch für große Bibliotheken:** Jede Änderung wird als kurzer Eintrag ins Journal
  geschrieben, statt jedes Mal den ganzen Index neu zu speichern
- **Sicherer Transport:** HTTPS im Container mit selbstsigniertem Zertifikat (die App zeigt
  den Fingerabdruck zum Vergleichen), eigenes Zertifikat, Reverse-Proxy oder reiner
  Heimnetz-Betrieb
- **Schlank und gehärtet:** ein statisches Go-Programm ohne fremde Abhängigkeiten, läuft ohne
  Root mit schreibgeschütztem Dateisystem. Images für amd64 und arm64

## Installieren

Voraussetzung ist Docker mit Compose. Die fertigen Images liegen unter
`ghcr.io/retropeter/formply3d-sync`.

```bash
mkdir formply3d-sync && cd formply3d-sync
curl -fsSLO https://raw.githubusercontent.com/RetroPeter/FormPly3D-Sync/main/docker-compose.yml
```

In der [`docker-compose.yml`](docker-compose.yml) bei `FORMPLY_TLS_HOSTS` die IP-Adresse
(und gern den Namen) deines Servers eintragen und starten:

```bash
docker compose up -d
```

Danach im Browser **`https://<adresse>:9090`** öffnen. Der Browser warnt beim ersten Besuch
vor dem selbstsignierten Zertifikat, das ist erwartet. Ist Port 9090 schon belegt, unter
`ports` zum Beispiel `"9091:9090"` eintragen und `https://<adresse>:9091` öffnen.

## Ersteinrichtung und Weboberfläche

Beim ersten Start fragt die Seite nach dem **Admin-Konto**. Als Name ist `Admin`
vorgeschlagen. Der Kasten erscheint nur, solange es kein Admin-Konto gibt, und nur aus dem
Heimnetz.

| Bereich | Wer | Was |
|---|---|---|
| **Übersicht** | jedes Konto | je eine Kachelreihe für FormPly3D (Designs, Fassungen, Server) und FormPly3D Vault (Dateien, Fassungen, Papierkorb) mit „Papierkorb leeren“ und „Vault-Daten leeren“ (jeweils mit Rückfrage), „Gelöschte Designs“ zum Wiederherstellen (nur solange etwas darin liegt), Speicher mit Verlauf, Version, Server-Adresse und Fingerabdruck für die App, angemeldete Geräte mit App (sperren); Admins können im Heimnetz den Fingerabdruck zurücksetzen |
| **Mein Konto** | jedes Konto | eigenes Passwort ändern (die anderen Geräte werden abgemeldet), Stand der Sync-Passphrase |
| **Konten** | Admins | Konten anlegen, Passwort setzen, Admin-Rechte geben/entziehen, Passphrase zurücksetzen, löschen, Geräte aufklappen und sperren |

Damit sich niemand aussperrt: Das eigene Konto ändert ein Admin unter „Mein Konto“, das
letzte Admin-Konto bleibt immer erhalten, und zum Löschen muss der Name eingetippt werden.
Die Anmeldung im Browser gilt nur für den Tab.

## In der App verbinden

In FormPly3D und in FormPly3D Vault oben rechts auf das Wolken-Symbol tippen
und eintragen:

- **Server:** `<adresse>:9090`, zum Beispiel `192.168.178.30:9090`. Die App probiert zuerst
  https. Unverschlüsseltes http nimmt sie nur im eigenen Netz und im VPN (private IPs,
  Gerätenamen, `.local`, `.lan`, `.home.arpa`, `.internal`), überall sonst ist https nötig
- **Benutzer**, **Passwort** und einen **Gerätenamen**
- **Sync-Passphrase:** Beim ersten Gerät eines Kontos legst du sie fest (mindestens
  12 Zeichen), alle weiteren Geräte brauchen dieselbe, in beiden Apps

Beim ersten Verbinden zeigt die App den **Fingerabdruck** des Server-Zertifikats. Vergleiche
ihn mit der Statusseite (Übersicht, Karte „In der App verbinden“) und tippe auf
**„Stimmt überein: vertrauen und verbinden“**.

> **Wichtig:** Die Sync-Passphrase kennt nur ihr. Geht sie verloren, kann niemand, auch
> nicht der Admin, die Designs wiederherstellen. Bewahre sie in einem Passwortmanager auf.

## Betriebsarten

| Datei | Modus | Für wen |
|---|---|---|
| [`docker-compose.yml`](docker-compose.yml) | `https` | **Empfohlen:** NAS oder Heimserver, Zugriff im Heimnetz oder per VPN |
| [`deploy/docker-compose.caddy.yml`](deploy/docker-compose.caddy.yml) | `proxy` | Zugriff aus dem Internet mit eigener Domain und Let's-Encrypt-Zertifikat |
| [`deploy/docker-compose.lan.yml`](deploy/docker-compose.lan.yml) | `lan` | nur Heimnetz, ohne TLS (die Designs bleiben trotzdem verschlüsselt) |

Von unterwegs am sichersten über ein VPN wie WireGuard oder Tailscale und den
`https`-Modus, mit `FORMPLY_ALLOWED_CIDRS="192.168.178.0/24,100.64.0.0/10"`.

## Einstellungen

| Variable | Standard | Bedeutung |
|---|---|---|
| `FORMPLY_MODE` | `https` | `https`, `lan` oder `proxy` |
| `FORMPLY_LISTEN` | `:9090` | Adresse und Port im Container |
| `FORMPLY_DATA` | `/data` | Datenverzeichnis |
| `FORMPLY_TLS_HOSTS` | leer | Namen und IPs für das selbstsignierte Zertifikat, durch Komma getrennt |
| `FORMPLY_TLS_CERT`, `FORMPLY_TLS_KEY` | leer | eigenes Zertifikat; leer = selbstsigniert in `/data/tls` |
| `FORMPLY_ALLOWED_CIDRS` | `lan`: private Netze | nur diese Client-Netze zulassen |
| `FORMPLY_TRUSTED_PROXIES` | private Netze | wer im `proxy`-Modus verbinden darf; der Proxy muss `X-Forwarded-Proto` und `X-Forwarded-For` setzen (Caddy und Traefik tun das von selbst) |
| `FORMPLY_WEB` | `lan` | Weboberfläche: `lan` (Heimnetz und erlaubte Netze), `on` (überall) oder `off` |
| `FORMPLY_MAX_BLOB_MB` | `1024` | größte Datei in MiB |
| `FORMPLY_KEEP_REVISIONS` | `10` | aufbewahrte Fassungen pro Design (Kanal `design`) |
| `FORMPLY_VAULT_KEEP_REVISIONS` | `3` | aufbewahrte Fassungen pro Vault-Datei |
| `FORMPLY_VAULT_TRASH_DAYS` | `60` | Tage im Vault-Papierkorb; `0` schaltet ihn ab |

## Ordner statt Volume (Synology & Co.)

Der Server läuft im Container als Benutzer `65532`, nicht als Root. Bindest du statt des
Docker-Volumes einen Ordner ein, muss er dort schreiben dürfen. Entweder einmal per SSH:

```bash
sudo mkdir -p /volume1/docker/formply3d-sync/data
sudo chown -R 65532:65532 /volume1/docker/formply3d-sync/data
```

oder den Container als deinen NAS-Benutzer laufen lassen, dem der Ordner schon gehört. Dazu
unter `formply3d-sync:` die Zeile `user: "1026:100"` ergänzen (auf einer Synology meist der
erste Benutzer und die Gruppe `users`; `id` im Terminal zeigt die Nummern). In beiden Fällen:

```yaml
    volumes:
      - /volume1/docker/formply3d-sync/data:/data
```

## Kommandozeile

Alles, was die Weboberfläche kann, geht auch im Container:

```bash
docker exec -it formply3d-sync formply-sync user add --admin Admin    # Admin-Konto anlegen
docker exec -it formply3d-sync formply-sync user add anna             # Konto anlegen
docker exec -it formply3d-sync formply-sync user passwd anna          # Passwort ändern
docker exec -it formply3d-sync formply-sync user admin anna on        # Admin-Rechte (off: entziehen)
docker exec -it formply3d-sync formply-sync user list
docker exec -it formply3d-sync formply-sync user delete anna
docker exec -it formply3d-sync formply-sync user reset-passphrase anna
docker exec -it formply3d-sync formply-sync device list [name]
docker exec -it formply3d-sync formply-sync device revoke <geräte-id>
docker exec    formply3d-sync formply-sync tls fingerprint
```

Passwörter werden verdeckt abgefragt. Für Skripte geht auch `FORMPLY_PASSWORD` oder eine
Pipe.

## Sichern und Aktualisieren

Alles liegt im Datenverzeichnis `/data`: `state.json` (Konten und Geräte), `users/…`
(verschlüsselte Designs und Vault-Dateien, Index und Journal) und `tls/` (Zertifikat). Weil die Designs verschlüsselt sind, darf
ein Backup auch bei einem fremden Anbieter liegen.

```bash
docker run --rm -v formply3d-sync_formply-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/formply3d-sync-$(date +%F).tar.gz -C /data .
```

Aktualisieren:

```bash
docker compose pull && docker compose up -d
```

## Wenn etwas nicht klappt

- **`Error response from daemon: Head "https://ghcr.io/v2/…": denied`:** Das Image gibt es
  unter diesem Namen nicht oder es ist nicht öffentlich. Der Name ist
  `ghcr.io/retropeter/formply3d-sync`.
- **`permission denied` im Log:** Der Datenordner gehört nicht dem Benutzer des Containers,
  siehe [Ordner statt Volume](#ordner-statt-volume-synology--co).
- **„Seite nicht erreichbar“:** `https://` mit eintippen, und `ports` muss auf den Port im
  Container zeigen (`"9090:9090"`). Im `lan`-Modus gibt es kein `https`.
- **Die Weboberfläche zeigt „404 page not found“:** Der Zugriff kommt nicht aus dem
  Heimnetz. Für ein VPN dessen Netz in `FORMPLY_ALLOWED_CIDRS` eintragen.
- **Eine Datei wird nicht hochgeladen („zu groß für den Server“):** Größer als
  `FORMPLY_MAX_BLOB_MB` (Standard 1024 MiB). Die App überspringt sie und gleicht den Rest ab;
  für größere Dateien den Wert erhöhen und den Container neu starten.
- **Die App meldet ein anderes Zertifikat:** Der Fingerabdruck ändert sich nur, wenn ein Admin
  ihn auf der Statusseite zurückgesetzt hat oder `/data/tls` gelöscht wurde. Wird das
  Zertifikat erneuert (Ablauf, geänderte `FORMPLY_TLS_HOSTS`), bleibt er gleich. Mit der
  Statusseite vergleichen und neu vertrauen.

## Sicherheit

- Weboberfläche und Kontenverwaltung sind standardmäßig nur aus privaten Netzen erreichbar,
  die Ersteinrichtung immer nur aus dem Heimnetz
- Das setzt voraus, dass der Server die echte Adresse des Absenders sieht. Manche
  Docker-Umgebungen reichen stattdessen die Adresse des Docker-Netzes durch (Docker Desktop,
  Docker ohne Root, IPv6 über die Portweiterleitung); dann sähe jeder Zugriff wie einer aus
  dem Heimnetz aus. Ist der Server aus dem Internet erreichbar, prüfe im Log
  (`docker logs formply3d-sync`), ob bei `client=` deine echte Adresse steht. Wenn nicht:
  `network_mode: host` verwenden oder `FORMPLY_WEB: "off"` setzen
- Passwörter werden mit PBKDF2-SHA256 (600 000 Runden) gespeichert. Nach zu vielen
  Fehlversuchen sperrt der Server die Adresse für 15 Minuten
- Jede Kontenänderung steht mit Admin-Name und Adresse im Log (`docker logs formply3d-sync`)
- Die Seite lädt nichts von fremden Servern und läuft unter einer strengen Content Security
  Policy

Sicherheitslücken bitte nicht als öffentliches Issue melden, sondern direkt an den Urheber.

## Build (GitHub Actions)

`.github/workflows/release.yml` prüft den Code (`go vet`, `go test`) und baut das Image für
amd64 und arm64. Ein Push auf `main`, der den Server ändert (nicht bei reinen
README-Änderungen), prüft nur. Gebaut und veröffentlicht wird das Image bei einem Versions-Tag
`v1.2.3` und manuell über „Run workflow“, damit kein automatisches Update einen ungetesteten
Stand bekommt.

Das Image heißt wie das Repo (`ghcr.io/retropeter/formply3d-sync`) und bekommt die Tags
`latest`, die Version aus dem Tag (von Hand: aus der Datei `VERSION`, zum Beispiel `1.0.0`) und
`1.0`. Für eine neue Version also `VERSION` hochzählen, pushen und das Tag setzen.

## Selbst bauen

```bash
git clone https://github.com/RetroPeter/FormPly3D-Sync.git && cd FormPly3D-Sync
docker compose build          # mit "build: ." in der docker-compose.yml
# oder ohne Docker (Go 1.27):
go test -race ./...
FORMPLY_DATA=./data FORMPLY_MODE=lan go run ./cmd/formply-sync serve
```

Protokoll und Verschlüsselungsformat für App-Clients: [docs/PROTOCOL.md](docs/PROTOCOL.md),
Testvektoren in `pkg/e2ee/testdata/vectors.json`. Der Kommandozeilen-Client
`formply-sync-cli` gleicht einen Ordner genauso ab wie die Apps, mit `--channel vault` auch
wie FormPly3D Vault.

Den Rust-Client der Apps unter `rust/formply-sync` prüfst du mit `cargo test`; mit
`FORMPLY_SYNC_BIN=<Pfad zum gebauten formply-sync>` laufen seine Tests auch gegen den echten
Server.

## Projektaufbau

```
cmd/formply-sync       Server und Verwaltung (serve, user, device, tls)
cmd/formply-sync-cli   Kommandozeilen-Client (Referenz für App-Clients)
internal/server        HTTP-API, Kanäle, Papierkorb, Live-Updates, Kontenverwaltung, Weboberfläche (web/)
internal/store         Konten, Geräte, verschlüsselte Ablage mit Index und Journal
internal/netguard      Betriebsarten und erlaubte Netze
internal/tlsutil       selbstsigniertes Zertifikat und Fingerabdruck
pkg/e2ee               Verschlüsselung (wie in den Apps)
pkg/client, pkg/syncer Client-Bibliothek und Ordnerabgleich
rust/formply-sync      Rust-Client für FormPly3D und FormPly3D Vault (Verschlüsselung, API, Ordnerabgleich)
deploy/                weitere Compose-Varianten, Caddyfile
docs/                  Protokoll, Logo
```

## Zweckbestimmung

FormPly3D Sync ist ein kostenloser, nicht-kommerzieller Open-Source-Server zum
verschlüsselten Abgleich von FormPly3D und FormPly3D Vault. Er ersetzt keine Datensicherung:
Designs und Bibliothek bitte zusätzlich auf einem anderen Datenträger sichern. Ohne die
Sync-Passphrase kann niemand verschlüsselte Daten wiederherstellen, auch nicht der Server. Fehler bitte über die [Issues](https://github.com/RetroPeter/FormPly3D-Sync/issues) melden.

## Unterstützen

FormPly3D, FormPly3D Sync und FormPly3D Vault sind kostenlos und frei. Wenn du das Projekt
unterstützen willst, freue ich mich über einen Kaffee.

<p align="center"><a href="https://www.buymeacoffee.com/RetroPeter"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="60" width="217"></a></p>

## Lizenz

© 2026 Peter Schäfer (RetroPeter) · [www.FormPly3D.de](https://www.FormPly3D.de) · [www.RetroPeter.de](https://www.RetroPeter.de)

FormPly3D Sync ist freie Software unter der
[GNU Affero General Public License v3.0 oder später](LICENSE) (AGPL-3.0-or-later).

**Name und Logo** „FormPly3D“, „FormPly3D Sync“, „FormPly3D Vault“ und das FormPly-Logo sind
davon ausgenommen (AGPL-3.0, Abschnitt 7 c und e): Wer FormPly3D Sync weitergibt, muss einen eigenen
Namen und ein eigenes Logo verwenden und darf seine Fassung nicht als das Original ausgeben.
Offizielle Fassungen veröffentlicht nur der Urheber. Einzelheiten stehen in [`NOTICE.md`](NOTICE.md).

Die Weboberfläche bringt die Schrift der Apps mit (Ubuntu Light, Ubuntu Font Licence) und
spricht Deutsch oder Englisch, je nach Sprache des Browsers. Der Server hat keine Abhängigkeiten
außer der Go-Standardbibliothek (BSD-3-Clause); ihre Lizenz, die der Schrift und ein Hinweis zu
den Paketen des Docker-Basis-Images stehen in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
