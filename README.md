# inwx_acme_cleanup

Python-Script zum Löschen alter ACME-TXT-Records (`_acme-challenge`) bei INWX über die JSON-RPC-API.

## Funktionen

- Listet alle Nameserver-Zonen mit der Anzahl der ACME-TXT-Records auf
- Auswahl einer oder mehrerer Domains (`3`, `1,4`, `2-5`, `a` = alle)
- Nach jeder Bereinigung zurück zur Übersicht mit aktualisierten Zahlen; `r` lädt neu, `q` beendet
- Sichert vor dem Löschen alle übrigen Records (ohne ACME) als JSON
- Löscht die ACME-TXT-Records nach Bestätigung
- Unterstützt 2FA (TOTP), Dry-Run und die INWX-Testumgebung (OTE)
- Nur Python-Standardbibliothek, keine Abhängigkeiten

## Verwendung

```bash
export INWX_USER=benutzer
export INWX_PASS=passwort            # optional, sonst interaktive Abfrage
export INWX_SHARED_SECRET=BASE32...  # optional, bei aktivierter 2FA

python3 inwx_acme_cleanup.py --dry-run   # nur anzeigen und sichern
python3 inwx_acme_cleanup.py             # löschen (mit Rückfrage)
```

| Option | Beschreibung |
|---|---|
| `--dry-run` | Nichts löschen, nur anzeigen und sichern |
| `--ote` | INWX-Testumgebung verwenden |
| `--backup-dir DIR` | Ordner für JSON-Sicherungen (Standard: `./inwx-backup`) |
| `-y`, `--yes` | Löschen ohne Rückfrage |

Sicherungen landen unter `inwx-backup/<domain>_<YYYYMMDD-HHMMSS>.json`.

## Hinweis

INWX speichert kein Anlagedatum für Records. Es werden daher **alle** `_acme-challenge`-TXT-Records der gewählten Domain gelöscht. Nicht ausführen, während eine DNS-01-Zertifikatserneuerung läuft.
