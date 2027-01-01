# SPDX-License-Identifier: AGPL-3.0-only
"""Notfallbefehle im Container:

python -m app.cli admin NAME      Admin-Konto anlegen oder Passwort setzen (entfernt 2FA)
python -m app.cli setup           Ersteinrichtung durch install.sh. Liest vier Zeilen: Admin-Name,
                                  Passwort, Reverse Proxys, öffentlicher RustDesk-Schlüssel.
                                  Leere Zeilen lassen den Punkt unverändert, - beim Proxy entfernt ihn.
python -m app.cli domain-reset    zurück zur Domain aus .env (danach: docker compose restart api)
"""
import base64
import getpass
import os
import sys
from urllib.parse import urlsplit

from starlette.exceptions import HTTPException

from .core import DB, Box, _secret, hash_password, now
from .weakpw import weak_password

WEAK = 3  # Exit-Code: install.sh fragt dann nach einem anderen Passwort


def refuse_weak(name: str, pw: str) -> None:
    if weak_password(pw, name, urlsplit(os.environ.get("PUBLIC_URL", "")).hostname or ""):
        print("Dieses Passwort ist zu leicht zu erraten. Wähle ein anderes", file=sys.stderr)
        raise SystemExit(WEAK)


def set_admin(db: DB, name: str, pw: str) -> None:
    row = db.one("SELECT * FROM users WHERE name=?", name)
    if row and row["pw"] is None:
        raise SystemExit("Dieser Name gehört einem authentik-Konto")
    if row:
        db.run("UPDATE users SET pw=?,is_admin=1,disabled=0,totp=NULL WHERE id=?", hash_password(pw), row["id"])
        db.run("DELETE FROM recovery WHERE user_id=?", row["id"])
        db.run("DELETE FROM tokens WHERE user_id=?", row["id"])
        db.run("DELETE FROM sessions WHERE user_id=?", row["id"])
    else:
        db.run("INSERT INTO users(name,pw,is_admin,created) VALUES(?,?,1,?)", name, hash_password(pw), now())


def setup(lines: list[str]) -> None:
    from . import main as web  # dieselben Prüfungen wie in der Verwaltung
    name, pw, proxies, key = (x.rstrip("\r\n") for x in (lines + [""] * 4)[:4])
    db, box = DB(os.environ.get("DB_PATH", "/data/panel.db")), Box(_secret("data_key"))
    try:
        nets = web.parse_proxies("" if proxies == "-" else proxies)
        if key and len(base64.b64decode(key, validate=True)) != 32:
            raise ValueError
    except HTTPException as exc:
        raise SystemExit(exc.detail) from exc
    except ValueError as exc:
        raise SystemExit("Das ist kein öffentlicher RustDesk-Schlüssel") from exc
    if name:
        if not web.DEVICE_ID.fullmatch(name) or not 12 <= len(pw) <= 1024:
            raise SystemExit("Name ungültig oder Passwort zu kurz (mindestens 12 Zeichen)")
        refuse_weak(name, pw)
        set_admin(db, name, pw)
    if proxies == "-":  # ohne Proxy gibt es keinen Zugriff von aussen, wie in der Verwaltung
        db.run("DELETE FROM meta WHERE name IN ('proxies','internet','account_outside','admin_outside')")
    if nets:
        db.run("INSERT OR REPLACE INTO meta VALUES('proxies',?)", box.seal({"nets": [str(n) for n in nets]}))
    if key:
        db.run("INSERT OR REPLACE INTO meta VALUES('rustdesk_key',?)", box.seal({"key": key}))
    print("Gespeichert")


def main() -> None:
    if sys.argv[1:] == ["setup"]:
        return setup(sys.stdin.read(10000).splitlines())
    if sys.argv[1:] == ["domain-reset"]:
        DB(os.environ.get("DB_PATH", "/data/panel.db")).set("domains", None)
        print("Es gilt wieder die Domain aus .env. Jetzt ausführen: docker compose restart api")
        return
    if len(sys.argv) != 3 or sys.argv[1] != "admin":
        raise SystemExit(__doc__)
    pw = getpass.getpass("Passwort (mind. 12 Zeichen): ")
    if len(pw) < 12 or pw != getpass.getpass("Wiederholen: "):
        raise SystemExit("Passwort zu kurz oder nicht gleich")
    refuse_weak(sys.argv[2], pw)
    set_admin(DB(os.environ.get("DB_PATH", "/data/panel.db")), sys.argv[2], pw)
    print("Gespeichert")


if __name__ == "__main__":
    main()
