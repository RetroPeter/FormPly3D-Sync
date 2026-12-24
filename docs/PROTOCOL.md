# FormPly3D Sync – Protokoll (API v1)

Diese Beschreibung ist die Vorlage für den Sync-Client in den Windows- und iOS-Apps.
Die Referenzimplementierung steht in `pkg/client`, `pkg/e2ee` und `pkg/syncer` (Go).

## Grundprinzip

- Der Server ist ein **verschlüsselter Objektspeicher mit Revisionen**. Er sieht nie
  Klartext: Weder Designs noch Dateinamen, Ordner oder Vorschaubilder.
- Jedes Objekt („Item“) hat eine vom Client gewählte ID, eine Revision `rev` und eine
  kontoweite Änderungsnummer `seq`.
- Schreiben ist **optimistisch**: Der Client sagt, auf welcher Revision seine Änderung
  aufbaut. Hat sich das Objekt inzwischen geändert, antwortet der Server mit `412`
  und der Client löst den Konflikt (siehe unten). Es geht nie stillschweigend etwas verloren.

## Transport

| Modus   | Transport                                     | Wann                          |
|---------|-----------------------------------------------|-------------------------------|
| `https` | TLS 1.2/1.3 direkt im Server                  | Standard                      |
| `proxy` | HTTPS am Reverse-Proxy (Caddy, Traefik)       | öffentlich mit Domain         |
| `lan`   | HTTP, nur Clients aus privaten Netzen         | reines Heimnetz               |

**Zertifikat anheften (Pinning):** Bei selbstsigniertem Zertifikat zeigt der Server beim Start
den Fingerabdruck `sha256:<64 hex>`. Das ist SHA-256 über das *SubjectPublicKeyInfo* (DER)
des Server-Zertifikats. Die App speichert ihn bei der Einrichtung und akzeptiert danach nur
noch genau diesen Schlüssel. Ohne Pin wird normal gegen die System-Zertifizierungsstellen geprüft.

## Erkennen des Servers

Vor allem anderen fragt der Client `GET /api/v1/info`, ohne Token. Nur wenn das Feld `name`
genau `FormPly3D Sync` lautet, sendet er Zugangsdaten. Jede andere Antwort (fremder Name, HTML,
`404`, anderes JSON) heißt: „Dies ist kein FormPly3D Sync Server.“ Keine Antwort, `429` und `502`
bis `504` (Proxy ohne Server dahinter) gelten als nicht erreichbar. Vor jedem Abgleich wird neu
gefragt, weil inzwischen ein anderer Server unter der Adresse antworten kann.

## Authentifizierung

`POST /api/v1/auth/login`

```json
{ "username": "peter", "password": "…", "device_name": "iPad Pro", "app": "FormPly3D" }
```

`app` ist optional und erscheint in der Geräteliste. Nur senden, wenn `/api/v1/info` das
Feature `device_app` meldet: Der Server lehnt unbekannte Felder ab.

Antwort `200`:

```json
{
  "token": "fpd_…",
  "device_id": "d_…",
  "account": { "user_id": "u_…", "username": "peter", "e2e_salt": "<base64>", "key_check": "<base64 oder leer>" }
}
```

Danach jede Anfrage mit `Authorization: Bearer <token>`. Der Token gilt, bis das Gerät
abgemeldet wird (`POST /api/v1/auth/logout`, `DELETE /api/v1/devices/{id}`) oder das
Passwort geändert wird. Der Token gehört in den sicheren Speicher des Systems
(iOS: Keychain, Windows: Credential Manager / DPAPI).

Fehlversuche: Nach 10 falschen Logins in 15 Minuten pro Adresse antwortet der Server
mit `429` und `Retry-After`.

## Ende-zu-Ende-Verschlüsselung (Format FPE1)

### Schlüssel

```
master   = PBKDF2-HMAC-SHA256(passphrase, base64decode(e2e_salt), 600000 Iterationen, 32 Byte)
blobKey  = HKDF-SHA256(ikm = master, salt = leer, info = "formply/blob/v1",  32 Byte)
metaKey  = HKDF-SHA256(ikm = master, salt = leer, info = "formply/meta/v1",  32 Byte)
checkKey = HKDF-SHA256(ikm = master, salt = leer, info = "formply/check/v1", 32 Byte)
```

Die **Sync-Passphrase** ist etwas anderes als das Konto-Passwort und verlässt das Gerät nie.
Sie muss auf allen Geräten gleich sein. Geht sie verloren, sind die Daten nicht wiederherstellbar.

### Passphrase prüfen (key_check)

Das erste Gerät erzeugt `key_check` und speichert ihn mit
`PUT /api/v1/account/key-check {"key_check": "…"}`. Das geht nur einmal (`409` danach).

```
key_check = base64( nonce(12) || AES-256-GCM(checkKey, nonce, "formply-key-check-v1", aad = "formply/v1|keycheck") )
```

Weitere Geräte entschlüsseln `key_check` und erkennen so eine falsche Passphrase,
bevor sie irgendetwas anfassen.

### Inhalt (Blob)

```
"FPE1" | 0x01 | base_nonce (12 Byte) | chunk_0 | chunk_1 | … | chunk_n
```

- Klartext wird in Blöcke zu 1 MiB (1 048 576 Byte) geteilt; alle außer dem letzten sind voll.
  Leerer Klartext ergibt genau einen leeren Block.
- `chunk_i = AES-256-GCM(blobKey, nonce_i, klartext_i, aad_i)`, also Klartextlänge + 16 Byte Tag.
- `nonce_i` = `base_nonce`, die letzten 8 Byte XOR `i` (uint64 big endian).
- `aad_i` = `"formply/v1|" + itemID + "|blob|" + uint64be(i) + final`, wobei `final` ein Byte
  `0x01` für den letzten Block und sonst `0x00` ist.
- Ein Block ist der letzte, wenn er kürzer als 1 MiB + 16 ist oder danach der Strom endet.
- Gesamtgröße: `17 + n + 16 · max(1, ceil(n / 1 MiB))`.

Das schützt gegen Verändern, Kürzen, Vertauschen von Blöcken und gegen das Verschieben
eines Blobs auf ein anderes Item.

### Metadaten

```
X-FormPly-Meta = base64( nonce(12) || AES-256-GCM(metaKey, nonce, json, aad = "formply/v1|" + itemID + "|meta") )
```

Inhalt des JSON (Referenz-Client):

```json
{ "v": 1, "path": "Projekte/Halterung.formply", "sha256": "<Klartext-SHA-256 hex>", "size": 12345, "mtime": 1763634000, "kind": "design", "channel": "design" }
```

`channel` wiederholt den Kanal des Items innerhalb der Verschlüsselung. Clients prüfen ihn
nach dem Entschlüsseln und überspringen Items eines fremden Kanals. Fehlt das Feld, gilt
`design`.

Höchstens 16 KiB nach Verschlüsselung. Die Apps können weitere Felder ergänzen,
z. B. ein kleines Vorschaubild.

### Testvektoren

`pkg/e2ee/testdata/vectors.json` enthält Schlüssel, Blob und Metadaten zu einer festen
Passphrase, festem Salt und festen Nonces. Eine neue Implementierung (Rust) muss genau
diese Bytes erzeugen.

## Kanäle

Ein Konto hat mehrere getrennte Kanäle. FormPly3D nutzt `design`, FormPly3D Vault nutzt
`vault`. Konto, Passphrase und FPE1 sind für alle Kanäle gleich.

| Kanal | Verlauf | Papierkorb |
|---|---|---|
| `design` | 10 Revisionen (`FORMPLY_KEEP_REVISIONS`) | keiner |
| `vault` | 3 Revisionen (`FORMPLY_VAULT_KEEP_REVISIONS`) | 60 Tage (`FORMPLY_VAULT_TRASH_DAYS`) |

- Den Kanal nennt der Client mit `?channel=<name>` oder dem Header `X-FormPly-Channel`.
  Fehlt beides, gilt `design`. Unbekannter Kanal oder Abfrage und Header widersprechen
  sich: `400 bad_channel`.
- Jedes Item trägt das Feld `channel`, Antworten auf `GET` den Header `X-FormPly-Channel`.
- Der Kanal wird beim Anlegen festgelegt. Ein `PUT` auf die ID mit anderem Kanal: `409 channel_mismatch`.
- `GET`, `HEAD` und `DELETE` auf ein Item eines anderen Kanals: `404`.
- `seq` bleibt kontoweit; ein Kanal sieht in `/changes` Lücken, wo ein anderer Kanal geändert wurde.
- `/api/v1/info` meldet `"features": ["channels", "trash", "device_app"]` und
  `"channels": [{"name": "design", "keep_revisions": 10, "trash_days": 0}, …]`.
  Fehlt `channels`, kennt der Server nur `design`.

## Objekte

| Methode | Pfad | Zweck |
|---|---|---|
| `GET` | `/api/v1/changes?since=<seq>&limit=<n>&channel=<k>` | Änderungen des Kanals nach `seq`, älteste zuerst |
| `GET` / `HEAD` | `/api/v1/items/{id}` | verschlüsselten Blob laden |
| `PUT` | `/api/v1/items/{id}` | neue Revision speichern |
| `DELETE` | `/api/v1/items/{id}` | löschen (Grabstein bleibt für andere Geräte) |
| `GET` | `/api/v1/events?channel=<k>` | Live-Benachrichtigungen des Kanals (Server-Sent Events) |
| `GET` | `/api/v1/trash?channel=<k>` | Papierkorb des Kanals |
| `POST` | `/api/v1/trash/{id}/restore` | Item wiederherstellen (neue Revision) |
| `DELETE` | `/api/v1/trash/{id}`, `/api/v1/trash` | ein Item bzw. den ganzen Papierkorb endgültig löschen |
| `DELETE` | `/api/v1/items?channel=<k>` | alles des Kanals im Konto endgültig entfernen (nicht `design`) |
| `GET` | `/api/v1/account` | Konto, Salt, key_check, Speicherbelegung (gesamt und je Kanal) |
| `GET` / `DELETE` | `/api/v1/devices[/{id}]` | Geräte anzeigen / abmelden |
| `GET` | `/api/v1/info`, `/api/v1/health` | öffentlich, ohne Token |

**IDs:** `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`; der Referenz-Client nutzt `f` + 22 Zeichen Zufall.

**Anlegen:** `PUT` mit `If-None-Match: *`. **Ändern:** `PUT` mit `If-Match: "<rev>"`.
**Löschen:** `DELETE` mit `If-Match: "<rev>"`. Ohne Bedingung antwortet der Server `428`.

Antworten auf `GET` tragen `ETag`, `X-FormPly-Rev`, `X-FormPly-Seq`,
`X-FormPly-SHA256` (des Chiffrats) und `X-FormPly-Meta`.

`/changes` antwortet

```json
{ "items": [ { "id": "…", "rev": 3, "seq": 41, "size": 1234, "sha256": "…", "meta": "…", "deleted": false, "updated_at": "…", "device_id": "d_…" } ],
  "seq": 41, "next": 41, "more": false }
```

Bei `more: true` mit `since = next` weiterblättern.

**Fehler** sind immer JSON: `{"error": "<code>", "message": "…"}`. Bei `412` zusätzlich
`"current": {…}` mit dem aktuellen Stand des Items.

## Papierkorb

In einem Kanal mit Papierkorb (`vault`) macht `DELETE` wie immer einen Grabstein, damit alle
Geräte die Datei löschen. Die letzte Fassung bleibt aber `trash_days` Tage verschlüsselt
liegen, ältere Fassungen werden entfernt.

`GET /api/v1/trash?channel=vault`:

```json
{ "channel": "vault", "trash_days": 60,
  "items": [ { "id": "f…", "rev": 3, "size": 1234, "sha256": "…", "meta": "…",
               "deleted_at": "…", "expires_at": "…", "device_id": "d_…" } ] }
```

`rev` ist die Revision des Grabsteins, `meta` die verschlüsselten Metadaten der gelöschten
Fassung (für Name und Vorschau im Papierkorb). `POST /api/v1/trash/{id}/restore` legt diese
Fassung als neue Revision an. Alle Geräte erhalten sie über `/changes` wie eine normale
Änderung. Antwort wie bei `PUT`. `DELETE /api/v1/trash/{id}` bzw. `DELETE /api/v1/trash`
löscht endgültig (`{"purged": n}`), der Grabstein bleibt. Abgelaufene Einträge entfernt der
Server stündlich selbst. Nicht im Papierkorb: `404 not_in_trash`.

`DELETE /api/v1/items?channel=vault` entfernt alles des Kanals im Konto endgültig: aktuelle
Items, Verlauf, Papierkorb und Grabsteine (`{"removed": n, "bytes": b}`). Die Geräte erfahren
davon nichts und behalten ihre Dateien; gedacht für eine Bibliothek, die nicht mehr über den
Server abgeglichen wird (etwa weil sie auf einer NAS liegt). Der Kanal `design` lässt sich so
nicht leeren (`400 bad_channel`).

## Speicherbelegung

`GET /api/v1/account`:

```json
{ "account": { … }, "device_id": "d_…",
  "items": 15, "bytes": 2048, "revisions": 40, "stored_bytes": 6144,
  "usage_by_channel": {
    "design": { "items": 12, "bytes": 600,  "revisions": 30, "stored_bytes": 1800, "trash_items": 0, "trash_bytes": 0 },
    "vault":  { "items": 3,  "bytes": 1448, "revisions": 10, "stored_bytes": 4344, "trash_items": 1, "trash_bytes": 512 } } }
```

- Die Felder oben sind die Summe über alle Kanäle.
- `items`/`bytes`: aktuelle Items und ihre Größe (Chiffrat). `revisions`/`stored_bytes`: alles
  auf der Platte, mit Verlauf und Papierkorb. `trash_items`/`trash_bytes`: wiederherstellbare Items.
- `design` ist immer vorhanden, andere Kanäle nur, wenn sie etwas enthalten. Jeder Eintrag ist
  immer ein Objekt mit diesen sechs Feldern.

## Konten verwalten

Für die Statusseite im Browser. Diese Endpunkte gibt es nur dort, wo auch die Statusseite
erreichbar ist (`FORMPLY_WEB`), die Einrichtung sogar nur aus dem Heimnetz.

| Methode | Pfad | Wer | Zweck |
|---|---|---|---|
| `GET` | `/api/v1/setup` | alle (Heimnetz) | `{"needed": true}`, solange es kein Admin-Konto gibt |
| `POST` | `/api/v1/setup` | alle (Heimnetz) | erstes Admin-Konto anlegen, Antwort wie beim Login; danach `409 setup_done` |
| `PUT` | `/api/v1/account/password` | jedes Konto | `{"current_password", "new_password"}`; meldet alle anderen Geräte ab |
| `GET` | `/api/v1/admin/users` | Admin | Konten mit Geräten, letzter Aktivität und Speicher |
| `POST` | `/api/v1/admin/users` | Admin | `{"username", "password", "admin"}` |
| `PUT` | `/api/v1/admin/users/{name}/password` | Admin | `{"password"}`; meldet alle Geräte des Kontos ab |
| `PUT` | `/api/v1/admin/users/{name}/admin` | Admin | `{"admin": true/false}` |
| `POST` | `/api/v1/admin/users/{name}/reset-passphrase` | Admin | key_check löschen |
| `DELETE` | `/api/v1/admin/users/{name}` | Admin | Konto, Geräte und Daten löschen |

Das eigene Konto ändert ein Admin nur über `/api/v1/account/password` (`409 self` sonst), und
das letzte Admin-Konto bleibt immer erhalten (`409 last_admin`). Weitere Fehlercodes:
`bad_name`, `short_password` (400), `exists` (409), `bad_password` (403), `forbidden` (403).
`/api/v1/account` meldet `"admin": true` für Admin-Konten.

## Live-Updates

`GET /api/v1/events` hält die Verbindung offen:

```
event: hello
data: {"seq":41,"channel":"design"}

id: 42
event: change
data: {"seq":42,"id":"f…","rev":4,"device_id":"d_…","channel":"design"}
```

Der Strom enthält nur Änderungen des angefragten Kanals.

Alle 25 s kommt ein Kommentar `: ping`. Bei Abbruch nach 5 s neu verbinden und mit
`/changes?since=<letzte seq>` nachholen. Events sind nur ein Hinweis; maßgeblich ist `/changes`.

## Sync-Ablauf im Client

1. **Holen:** `/changes?since=<gespeicherte seq>`.
   - Eigene Änderung (bekannte ID, lokale `rev` ≥ Server-`rev`): überspringen.
   - Gelöscht: lokale Datei löschen, falls lokal unverändert; sonst lokale Version als neues Item behalten.
   - Neu oder geändert, lokal unverändert: herunterladen, entschlüsseln, Klartext-Hash prüfen, atomar ersetzen.
   - Lokal **und** entfernt geändert: fremde Version als „Name (Konflikt Datum).ext“ speichern
     (ein langer Name wird dafür am Ende gekürzt), eigene Version danach hochladen.
   - Pfade aus Metadaten prüfen: keine absoluten Pfade, kein `..`, kein `\`, kein Laufwerksbuchstabe.
2. **Senden:** geänderte und neue Dateien mit `If-Match` / `If-None-Match` hochladen.
   Bei `412`: fremde Version als Konfliktkopie laden, dann mit `current.rev` erneut hochladen.
3. **Lokal Gelöschtes** mit `DELETE` + `If-Match` entfernen. Bei `412` wurde es anderswo
   geändert: wiederherstellen statt löschen.
4. Neue `seq` speichern.
