#!/usr/bin/env python3
"""
inwx_acme_cleanup.py – löscht alte ACME-TXT-Records (_acme-challenge) bei INWX.

Ablauf:
  1. Login bei der INWX-API (optional mit 2FA/TOTP)
  2. Alle Domains (Nameserver-Zonen) auflisten, mit Anzahl der ACME-TXT-Records
  3. Domain(s) auswählen (q = beenden)
  4. Alle übrigen Records (ohne ACME) als JSON sichern
  5. Nach Bestätigung die ACME-TXT-Records löschen
  6. Zurück zur Übersicht (2), bis mit q beendet wird

Zugangsdaten (Umgebungsvariablen oder interaktive Abfrage):
  INWX_USER            Benutzername
  INWX_PASS            Passwort
  INWX_SHARED_SECRET   optional: TOTP-Secret (Base32) bei aktivierter 2FA

Nur Python-Standardbibliothek, keine Zusatzpakete nötig.
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import http.cookiejar
import json
import os
import struct
import sys
import time
import urllib.request
from datetime import datetime

API_LIVE = "https://api.domrobot.com/jsonrpc/"
API_OTE = "https://api.ote.domrobot.com/jsonrpc/"
ACME_PREFIX = "_acme-challenge"


class InwxError(Exception):
    pass


class InwxClient:
    def __init__(self, url):
        self.url = url
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )

    def call(self, method, params=None):
        payload = json.dumps({"method": method, "params": params or {}}).encode()
        req = urllib.request.Request(
            self.url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "inwx-acme-cleanup/1.0"},
        )
        with self.opener.open(req, timeout=60) as resp:
            data = json.loads(resp.read().decode())
        code = data.get("code")
        if code not in (1000, 1001):
            raise InwxError(f"{method}: {code} {data.get('msg')} {data.get('reason', '')}".strip())
        return data.get("resData", {}) or {}

    def login(self, user, password, shared_secret=None):
        res = self.call("account.login", {"user": user, "pass": password})
        tfa = str(res.get("tfa", "0"))
        if tfa not in ("0", "", "None"):
            if shared_secret:
                tan = totp(shared_secret)
            else:
                tan = input("2FA-Code (TAN): ").strip()
            self.call("account.unlock", {"tan": tan})

    def logout(self):
        try:
            self.call("account.logout")
        except Exception:
            pass

    def list_domains(self):
        domains, page, limit = [], 1, 250
        while True:
            res = self.call("nameserver.list", {"page": page, "pagelimit": limit})
            batch = res.get("domains", []) or []
            domains.extend(d["domain"] for d in batch if d.get("domain"))
            total = int(res.get("count", len(domains)))
            if not batch or len(domains) >= total:
                break
            page += 1
        return sorted(set(domains))

    def records(self, domain):
        res = self.call("nameserver.info", {"domain": domain})
        return res.get("record", []) or []

    def delete_record(self, record_id):
        self.call("nameserver.deleteRecord", {"id": int(record_id)})


def totp(secret, interval=30, digits=6):
    secret = secret.replace(" ", "").upper()
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = struct.pack(">Q", int(time.time()) // interval)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def is_acme(record):
    name = str(record.get("name", "")).lower()
    return record.get("type", "").upper() == "TXT" and (
        name == ACME_PREFIX or name.startswith(ACME_PREFIX + ".")
    )


def parse_selection(text, count):
    text = text.strip().lower()
    if text in ("a", "alle", "all"):
        return list(range(count))
    chosen = set()
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            chosen.update(range(int(start) - 1, int(end)))
        else:
            chosen.add(int(part) - 1)
    if any(i < 0 or i >= count for i in chosen):
        raise ValueError("Nummer außerhalb des Bereichs")
    return sorted(chosen)


def backup(domain, records, backup_dir):
    os.makedirs(backup_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(backup_dir, f"{domain}_{stamp}.json")
    data = {
        "domain": domain,
        "created": datetime.now().isoformat(timespec="seconds"),
        "note": "Alle Records der Zone ohne _acme-challenge-TXT-Records",
        "count": len(records),
        "records": records,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    return path


def pause():
    input("\nWeiter mit Enter … ")


def show_overview(client, domains):
    print(f"\n{'Nr':>4}  {'Domain':<45} {'ACME-TXT':>8}  {'Records':>7}")
    print("-" * 70)
    total = 0
    for i, d in enumerate(domains, 1):
        try:
            recs = client.records(d)
            acme = sum(1 for r in recs if is_acme(r))
            total += acme
            print(f"{i:>4}  {d:<45} {acme:>8}  {len(recs):>7}")
        except InwxError as e:
            print(f"{i:>4}  {d:<45} {'Fehler':>8}  ({e})")
    print("-" * 70)
    print(f"      {'Summe':<45} {total:>8}\n")
    if total == 0:
        print("Aktuell keine ACME-TXT-Records vorhanden.\n")


def process_domain(client, domain, args):
    recs = client.records(domain)  # frisch laden, falls sich etwas geändert hat
    acme = [r for r in recs if is_acme(r)]
    rest = [r for r in recs if not is_acme(r)]

    print(f"\n=== {domain} ===")
    if not acme:
        print("Keine ACME-TXT-Records, übersprungen.")
        return

    path = backup(domain, rest, args.backup_dir)
    print(f"Sicherung ({len(rest)} Records ohne ACME): {path}")

    print(f"{len(acme)} ACME-TXT-Record(s):")
    for r in acme:
        print(f"  id={r.get('id'):<10} {r.get('name')}  \"{r.get('content')}\"")

    if args.dry_run:
        print("Dry-Run: nichts gelöscht.")
        return
    if not args.yes:
        if input(f"Diese {len(acme)} Record(s) löschen? [j/N] ").strip().lower() not in ("j", "ja", "y", "yes"):
            print("Übersprungen.")
            return

    ok = 0
    for r in acme:
        try:
            client.delete_record(r["id"])
            ok += 1
        except InwxError as e:
            print(f"  Fehler bei id={r.get('id')}: {e}")
    print(f"{ok}/{len(acme)} gelöscht.")


def main():
    ap = argparse.ArgumentParser(description="Alte ACME-TXT-Records bei INWX löschen")
    ap.add_argument("--ote", action="store_true", help="INWX-Testumgebung (OTE) verwenden")
    ap.add_argument("--dry-run", action="store_true", help="nichts löschen, nur anzeigen und sichern")
    ap.add_argument("--backup-dir", default="inwx-backup", help="Ordner für JSON-Sicherungen (Standard: ./inwx-backup)")
    ap.add_argument("-y", "--yes", action="store_true", help="Löschen ohne Rückfrage")
    args = ap.parse_args()

    user = os.environ.get("INWX_USER") or input("INWX-Benutzer: ").strip()
    password = os.environ.get("INWX_PASS") or getpass.getpass("INWX-Passwort: ")
    secret = os.environ.get("INWX_SHARED_SECRET")

    client = InwxClient(API_OTE if args.ote else API_LIVE)
    try:
        client.login(user, password, secret)
    except InwxError as e:
        sys.exit(f"Login fehlgeschlagen: {e}")

    try:
        print("Lade Domains …")
        domains = client.list_domains()
        if not domains:
            sys.exit("Keine Nameserver-Zonen gefunden.")

        while True:
            show_overview(client, domains)
            sel = input("Domain(s) wählen (z. B. 3 | 1,4 | 2-5 | a = alle | r = neu laden | q = beenden): ").strip().lower()
            if sel in ("q", "quit", "exit", "beenden"):
                print("Beendet.")
                break
            if sel in ("", "r"):
                continue
            try:
                indices = parse_selection(sel, len(domains))
            except ValueError as e:
                print(f"Ungültige Auswahl: {e}")
                pause()
                continue

            for idx in indices:
                try:
                    process_domain(client, domains[idx], args)
                except InwxError as e:
                    print(f"Fehler bei {domains[idx]}: {e}")
            pause()
    finally:
        client.logout()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nAbgebrochen.")
