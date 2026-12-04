# Änderungen

## 1.0.3

- Statusseite wie die Apps: oben links der helle Schriftzug, die Reiter in einer Pille in der Mitte, Karten mit weichem Schatten.
- In der README und auf der Statusseite überall der helle Schriftzug.
- Weboberfläche: „Papierkorb leeren“ und „Vault-Daten leeren“ unter den Vault-Kacheln, jeweils mit Rückfrage. Letzteres entfernt alle Vault-Dateien des Kontos vom Server (`DELETE /api/v1/items?channel=vault`), die Designs bleiben.
- Passwortmanager-Symbole in den Eingabefeldern der Weboberfläche werden richtig angezeigt.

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
