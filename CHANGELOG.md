# Änderungen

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
