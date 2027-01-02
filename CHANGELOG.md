# Änderungen

## 1.6.2

- Weboberfläche: dunkler Modus. Oben rechts stehen drei Symbole für die Darstellung: System, Hell, Dunkel. Die Wahl bleibt in diesem Browser gespeichert; „System“ folgt dem Gerät, auch während die Seite offen ist. Im Dunkeln zeigt die Seite dunkle Logos von Sync, FormPly3D und Vault.
- Das Docker-Image baut auf Debian 13 auf (distroless static-debian13); die bisherige Grundlage mit Debian 12 wird nicht mehr aktualisiert.
- Rust-Client: Die Bausteine für die Verschlüsselung sind auf dem neuesten Stand (aes-gcm 0.11, sha2 0.11, hkdf 0.13, pbkdf2 0.13). Das Dateiformat bleibt Byte für Byte gleich, ältere und neuere Geräte arbeiten weiter zusammen.
- Rust-Client: Der Baustein für den Schlüsselbund des Systems ist unter Windows, macOS und Linux auf dem neuesten Stand (keyring 4.2). Gespeicherte Anmeldungen und Passphrasen bleiben lesbar, sie liegen unter demselben Namen wie bisher. Auf dem iPad bleibt es bei keyring 3.6.
- Der Workflow nutzt die aktuellen GitHub-Bausteine; die Warnung zu Node.js 20 in den Läufen entfällt.
- Am gespeicherten Bestand und am Abgleich ändert sich nichts. Die Versionsnummer zieht mit FormPly3D und FormPly3D Vault gleich; eine Version 1.6.1 des Servers gab es nicht.

## 1.6.0

- Rust-Client: Eine Datei, deren Name sich auf einem Gerät nicht anlegen lässt, hält den Abgleich dort nicht mehr auf. Das betrifft unter Windows Namen mit ? oder :, sehr lange Namen und eine Datei, die dort steht, wo ihr Ordner hingehört. Bisher blieb jeder Lauf an dieser Datei stehen: Nichts Neueres kam an, nichts ging hoch. Jetzt wird sie auf diesem Gerät übersprungen und im Protokoll mit Namen genannt.
- Rust-Client und Kommandozeile: Die Kopie bei einem Konflikt („Name (Konflikt Datum)“) bekommt immer einen Namen, den das Gerät anlegen kann; ein langer Name wird dafür am Ende gekürzt. Bisher wurde er ab etwa 225 Zeichen zu lang: Im Rust-Client blieb jeder Lauf daran stehen, die Kommandozeile suchte endlos weiter.
- Rust-Client: Die Einstellungen (sync.json) werden in eine Kopie geschrieben, die dann die Datei ersetzt. Ein Absturz mitten im Schreiben hinterlässt die alten Einstellungen statt einer halben Datei. Die Datei gehört von Anfang an nur dem Benutzer.
- Rust-Client, Kommandozeile und Server: Eine in IPv6 verpackte IPv4-Adresse (::ffff:192.168.1.5) gilt nicht mehr als eigenes Netz. Die Regel, wohin http gehen darf, ist jetzt in allen Apps wortgleich und wird überall mit derselben Liste geprüft (testdata/server-addresses.json).
- Der Workflow heißt „FormPly3D Sync Server“, seine Läufe „Version v1.6.0 - FormPly3D Sync Server“.
- Am gespeicherten Bestand ändert sich nichts. Großer Versionssprung auf 1.6.0 wegen umfangreicher Änderungen am Code.

## 1.0.10

- Rust-Client und Kommandozeile prüfen vor der Anmeldung und vor jedem Abgleich, ob unter der Adresse ein FormPly3D Sync Server antwortet. Passwort und Token gehen an keinen anderen Server; die Meldung lautet „Dies ist kein FormPly3D Sync Server.“
- Der Server selbst ist unverändert, die Prüfung passt zu allen Versionen ab 1.0.3.

## 1.0.9

- Rust-Client: Als Server-Adresse reicht die Adresse ohne https:// oder http:// (etwa 192.168.178.30:9090). Zuerst wird https probiert, auch mit eigenem Zertifikat (dann erscheint wie bisher der Fingerabdruck), danach http, das aber nur im eigenen Netz. Die gefundene Adresse geht an die App, damit sie beim nächsten Start nicht neu sucht.
- Rust-Client und Kommandozeile: Unverschlüsseltes http geht nur noch im eigenen Netz und im VPN, überall sonst ist https nötig. Kontoname und Passwort gehen damit nicht mehr lesbar durchs Internet. Eine früher eingetragene http-Adresse im Internet verbindet nicht mehr.
- Weboberfläche, „Über FormPly3D Sync“: Links zu Impressum und Datenschutz von FormPly3D.
- README: neues Bild der Weboberfläche.
- Am Abgleich und an den gespeicherten Daten ändert sich nichts; die Versionsnummer zieht mit FormPly3D und FormPly3D Vault gleich.

## 1.0.7

- Weboberfläche wie die Apps: dieselbe Schrift (Ubuntu Light), Knöpfe hellgrau ohne Rahmen mit Ecken wie in den Apps, Auswahlknöpfe als einzelne Pillen, kurze Nachfragen komplett mittig, alle Knöpfe einer Reihe gleich breit.
- Weboberfläche auch auf Englisch: Sie richtet sich nach der Sprache des Browsers.
- Weboberfläche: Graue Trennstriche gliedern die Übersicht (FormPly3D, Vault, Verbinden, Geräte), dazu Striche im Info-Fenster um den Kaffee-Kasten und über den Knöpfen in den Bestätigungsfenstern; die Knöpfe stehen dort jetzt mittig, wie in FormPly3D und im Vault.
- Papierkorb auch für Designs: Gelöschte Designs bleiben 60 Tage auf dem Server. In der Weboberfläche erscheint dann die Karte „Gelöschte Designs“, dort holt jedes Konto seine Designs zurück („Wiederherstellen“); beim nächsten Abgleich kommen sie wieder auf die Geräte. „Papierkorb leeren“ entfernt sie sofort endgültig.
- Die Sperre nach zu vielen Fehlversuchen beim Anmelden greift auch dann, wenn viele Versuche gleichzeitig ankommen.
- Ein Konto ohne Namen lässt sich nicht mehr anlegen.
- Bricht der Server beim Schreiben ab (Stromausfall, Absturz), gehen beim nächsten Start keine später gespeicherten Änderungen mehr verloren.
- `proxy`-Modus: Anfragen ohne `X-Forwarded-For` werden abgewiesen, damit die Sperre nach Fehlversuchen und die Heimnetz-Prüfung immer die echte Adresse sehen. Caddy und Traefik setzen den Wert von selbst.
- Rust-Client: Ist der Server nicht erreichbar, versucht es die App von selbst wieder, erst nach 5 Sekunden, dann in wachsenden Abständen bis zu 5 Minuten; „Jetzt abgleichen“ versucht es sofort. Die erste Anmeldung an einem falschen oder ausgeschalteten Server meldet den Fehler weiterhin gleich.
- Rust-Client: Ein abgebrochener Download oder eine volle Festplatte überspringt eine Datei nicht mehr dauerhaft; sie kommt beim nächsten Abgleich.
- `proxy`-Modus: Hängt der Proxy die Adresse des Absenders als eigene Kopfzeile an, zählt jetzt diese und nicht mehr eine Zeile, die der Absender selbst mitgeschickt hat. Sonst ließen sich Heimnetz-Prüfung und Anmeldesperre von außen umgehen.
- Eine Anfrage muss ihren Inhalt innerhalb von 30 Sekunden schicken; langsam tröpfelnde Verbindungen können den Server nicht mehr blockieren. Up- und Downloads angemeldeter Geräte sind davon ausgenommen.
- Die Sperre nach Fehlversuchen gilt beim Ändern des Passworts genauso wie beim Anmelden und zählt bei IPv6 pro Anschluss (/64) statt pro Adresse.
- Das Docker-Image wird nur noch für ein Versions-Tag (`v1.2.3`) oder von Hand veröffentlicht, nicht mehr bei jedem Push.
- Weboberfläche: Knöpfe brechen nicht mehr um; Unterordner der Seite zeigen keine Dateiliste mehr.
- README und Compose-Datei: Hinweis für Docker-Umgebungen, die dem Server nicht die echte Adresse des Absenders durchreichen.
- Kommentare im Code und in den Compose-Dateien durchgehend auf Englisch.
- Gebaut mit Go 1.27.
- GitHub-Abläufe laufen nur noch mit den Rechten, die sie brauchen.
- Herausgeber „Peter Schäfer (RetroPeter)“.

## 1.0.6

- Rust-Client, Funktion `app`: Unter Android liegen Konto und Schlüssel in Dateien im privaten Ordner der App (dort gibt es keinen Schlüsselbund); FormPly3D für Android nutzt Sync damit voll.

## 1.0.5

- Statusseite wie die Apps: oben links der helle Schriftzug, die Reiter in einer Pille in der Mitte, Karten mit weichem Schatten.
- In der README und auf der Statusseite überall der helle Schriftzug.
- Weboberfläche: „Papierkorb leeren“ und „Vault-Daten leeren“ unter den Vault-Kacheln, jeweils mit Rückfrage. Letzteres entfernt alle Vault-Dateien des Kontos vom Server (`DELETE /api/v1/items?channel=vault`), die Designs bleiben.
- Passwortmanager-Symbole in den Eingabefeldern der Weboberfläche werden richtig angezeigt.
- Was `formply-sync user …` und `formply-sync device …` neben dem laufenden Server ändern (Konto anlegen, Gerät abmelden …), übernimmt der Server, statt es beim nächsten Speichern zu überschreiben.
- Geräte, die sich 180 Tage nicht gemeldet haben, werden abgemeldet.
- Fehlversuche beim Anmelden zählen auch nach einer erfolgreichen Anmeldung weiter (kein Zurücksetzen durch ein zweites Konto).
- Lange Gerätenamen werden nicht mehr mitten in einem Zeichen abgeschnitten.
- Rust-Client: hält an, wenn mehr als die Hälfte der abgeglichenen Dateien (ab 10) im Ordner fehlen, und lässt die App fragen; überspringt beschädigte Einträge; liest unveränderte Dateien nicht neu; probiert alle Adressen eines Servernamens; begrenzt die Kopfzeilen einer Antwort.
- Rust-Client, Funktion `app`: Konto, Schlüsselbund und Abgleich-Hintergrund, die FormPly3D und FormPly3D Vault gemeinsam nutzen.
- Referenz-Client: `sync ORDNER --delete-many` löscht auch dann auf dem Server, wenn mehr als die Hälfte fehlt; ohne den Schalter bricht er ab.

## 1.0.1

- Statusseite in den Farben von FormPly3D und FormPly3D Vault.
- Info-Fenster wie in den Apps, mit Link auf www.FormPly3D.de.
- Der Hinweis zur Sync-Passphrase nennt auch die Vault-Dateien.
- Der Rust-Client von FormPly3D und FormPly3D Vault liegt jetzt hier (`rust/formply-sync`), statt als zwei getrennte Kopien in den Apps. Seine Tests prüfen gegen die Testvektoren und den echten Server.

## 1.0.0

Erste Veröffentlichung.

- Eigener Kanal für FormPly3D Vault, mit denselben Konten und derselben Verschlüsselung.
- Papierkorb für Vault-Dateien: 60 Tage wiederherstellbar.
- Verlauf: die letzten 10 Fassungen jedes Designs, die letzten 3 jeder Vault-Datei.
- Dateien bis 1 GB (`FORMPLY_MAX_BLOB_MB`).
- Statusseite mit Übersicht für FormPly3D und Vault, Umschalter Benutzer/Admin und Info-Fenster (Deutsch/Englisch).
- Alle verwendeten Lizenzen in `THIRD_PARTY_LICENSES.md` und im Container.
