# SPDX-License-Identifier: AGPL-3.0-only
"""Konfiguration, Datenbank und Kryptografie."""
import asyncio
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from collections import deque
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet


def _secret(name: str) -> str:
    path = Path(os.environ.get("SECRETS_DIR", "/run/secrets")) / name
    return path.read_text().strip() if path.is_file() else ""


def _flag(name: str, default: str) -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes")


class Config:
    def __init__(self) -> None:
        env = os.environ.get
        url = env("PUBLIC_URL", "").rstrip("/").lower().removesuffix(":443")
        self.proxied = False  # sobald unter /admin ein Reverse Proxy eingetragen ist
        self.fixed_port = env("PUBLIC_PORT", "").strip()
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.path:
            raise SystemExit("PUBLIC_URL muss die Form https://name:port haben")
        if parts.port == 21114:
            raise SystemExit("Port 21114 geht nicht: RustDesk entfernt ihn aus https-Adressen")
        # Die Hauptdomain lässt sich unter /admin wechseln, während eines Wechsels gelten mehrere
        self.env_host = self.host = parts.hostname
        self.more: list[str] = []
        self.port = f":{parts.port}" if parts.port else ""
        self.bind_ip, self.https_port = env("BIND_IP", ""), env("HTTPS_PORT", "443")
        self.ws = {"id": env("RUSTDESK_ID_WS", ""), "relay": env("RUSTDESK_RELAY_WS", "")}
        self.db_path = env("DB_PATH", "/data/panel.db")
        self.data_key = _secret("data_key")
        self.local_login = _flag("LOCAL_LOGIN", "true")
        self.token_days = int(env("TOKEN_DAYS", "7"))
        self.audit_days = int(env("AUDIT_DAYS", "90"))
        self.language = "en" if env("UI_LANGUAGE", "de").lower().startswith("en") else "de"
        self.issuer = env("OIDC_ISSUER", "").strip()
        self.client_id = env("OIDC_CLIENT_ID", "").strip()
        self.client_secret = _secret("oidc_client_secret")
        self.oidc_name = env("OIDC_NAME", "authentik")
        self.user_group = env("OIDC_USER_GROUP", "").strip()
        self.admin_group = env("OIDC_ADMIN_GROUP", "").strip()
        self.oidc_ca = env("OIDC_CA_FILE", "").strip()
        if self.issuer and not self.issuer.startswith("https://"):
            raise SystemExit("OIDC_ISSUER muss mit https:// beginnen")
        if self.issuer and not (self.client_id and self.client_secret):
            raise SystemExit("OIDC_CLIENT_ID oder secrets/oidc_client_secret fehlt")

    @property
    def hosts(self) -> tuple[str, ...]:
        return self.host, *self.more

    @property
    def direct_url(self) -> str:
        return f"https://{self.host}{self.port}"

    @property
    def public_url(self) -> str:
        """Adresse für Clients. Hinter einem Reverse Proxy ohne Port, wenn nichts anderes gesetzt."""
        if self.proxied and not self.fixed_port:
            return f"https://{self.host}"
        return self.direct_url

    @property
    def origins(self) -> tuple[str, ...]:
        fixed = f":{self.fixed_port}" if self.fixed_port not in ("", "443") else ""
        return tuple({f"https://{h}{p}" for h in self.hosts for p in ("", self.port, fixed)})

    @property
    def oidc(self) -> bool:
        return bool(self.issuer)


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
  is_admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
  pw TEXT, iss TEXT, sub TEXT, created INTEGER NOT NULL,
  totp BLOB, totp_step INTEGER NOT NULL DEFAULT 0, UNIQUE(iss, sub));
CREATE TABLE IF NOT EXISTS tokens(
  hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
  device TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
  csrf TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS devices(
  id TEXT PRIMARY KEY, uuid TEXT NOT NULL, approved INTEGER NOT NULL DEFAULT 0,
  info TEXT NOT NULL DEFAULT '{}', owner INTEGER REFERENCES users ON DELETE SET NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, ip TEXT NOT NULL,
  mismatches INTEGER NOT NULL DEFAULT 0,
  group_id INTEGER REFERENCES device_groups ON DELETE SET NULL, domain TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS books(
  guid TEXT PRIMARY KEY, user_id INTEGER UNIQUE REFERENCES users ON DELETE CASCADE,
  name TEXT UNIQUE COLLATE NOCASE, note TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS book_access(
  guid TEXT NOT NULL REFERENCES books ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
  rule INTEGER NOT NULL, PRIMARY KEY(guid, user_id));
CREATE TABLE IF NOT EXISTS device_groups(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS group_users(
  group_id INTEGER NOT NULL REFERENCES device_groups ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE, PRIMARY KEY(group_id, user_id));
CREATE TABLE IF NOT EXISTS book_groups(
  guid TEXT NOT NULL REFERENCES books ON DELETE CASCADE,
  group_id INTEGER NOT NULL REFERENCES device_groups ON DELETE CASCADE,
  rule INTEGER NOT NULL, PRIMARY KEY(guid, group_id));
CREATE TABLE IF NOT EXISTS recovery(
  user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
  hash TEXT NOT NULL, PRIMARY KEY(user_id, hash));
CREATE TABLE IF NOT EXISTS conns(
  n INTEGER PRIMARY KEY, device TEXT NOT NULL, conn INTEGER NOT NULL, ip TEXT NOT NULL,
  peer TEXT NOT NULL DEFAULT '', peer_name TEXT NOT NULL DEFAULT '',
  type INTEGER NOT NULL DEFAULT -1, started INTEGER NOT NULL, ended INTEGER);
CREATE INDEX IF NOT EXISTS conns_open ON conns(device, ended);
CREATE TABLE IF NOT EXISTS outbox(
  n INTEGER PRIMARY KEY, created INTEGER NOT NULL, due INTEGER NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0, subject TEXT NOT NULL, body TEXT NOT NULL,
  file TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS ab_peers(
  guid TEXT NOT NULL REFERENCES books ON DELETE CASCADE, peer TEXT NOT NULL,
  blob BLOB NOT NULL, PRIMARY KEY(guid, peer));
CREATE TABLE IF NOT EXISTS ab_tags(
  guid TEXT NOT NULL REFERENCES books ON DELETE CASCADE, name TEXT NOT NULL,
  color INTEGER NOT NULL, PRIMARY KEY(guid, name));
CREATE TABLE IF NOT EXISTS audit(
  n INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
  device TEXT NOT NULL, nonce TEXT UNIQUE, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gateway(
  id TEXT PRIMARY KEY, uuid TEXT NOT NULL, pk TEXT NOT NULL, ip TEXT NOT NULL, seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
"""

# Spalten, die CREATE TABLE IF NOT EXISTS bei einer vorhandenen Tabelle nicht nachträgt
COLUMNS = (("users", "totp", "BLOB"), ("users", "totp_step", "INTEGER NOT NULL DEFAULT 0"),
           ("devices", "group_id", "INTEGER REFERENCES device_groups ON DELETE SET NULL"),
           ("devices", "domain", "TEXT NOT NULL DEFAULT ''"))


class DB:
    def __init__(self, path: str) -> None:
        old = os.umask(0o077)
        try:
            self.con = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        finally:
            os.umask(old)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA foreign_keys=ON")
        self.con.execute("PRAGMA busy_timeout=5000")
        self.con.executescript(SCHEMA)
        for table, column, kind in COLUMNS:  # ergänzt, was einer älteren Datenbank fehlt
            if column not in {r["name"] for r in self.con.execute(f"PRAGMA table_info({table})")}:
                self.con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")

    def run(self, sql: str, *args):
        return self.con.execute(sql, args)

    def one(self, sql: str, *args):
        return self.con.execute(sql, args).fetchone()

    def all(self, sql: str, *args):
        return self.con.execute(sql, args).fetchall()

    def log(self, kind: str, device: str, data: dict, nonce: str | None = None) -> bool:
        """False, wenn das Gerät denselben Eintrag schon einmal geschickt hat."""
        return bool(self.run("INSERT OR IGNORE INTO audit(ts,kind,device,nonce,data) VALUES(?,?,?,?,?)",
                 now(), kind, device, nonce, json.dumps(data, ensure_ascii=False)).rowcount)

    def setting(self, name: str):
        row = self.one("SELECT value FROM meta WHERE name=?", name)
        return row["value"] if row else None

    def set(self, name: str, value) -> None:
        if value is None:
            self.run("DELETE FROM meta WHERE name=?", name)
        else:
            self.run("INSERT OR REPLACE INTO meta VALUES(?,?)", name, value)

    def cleanup(self, audit_days: int) -> None:
        self.run("DELETE FROM tokens WHERE expires<?", now())
        self.run("DELETE FROM sessions WHERE expires<?", now())
        self.run("DELETE FROM audit WHERE ts<?", now() - audit_days * 86400)
        self.run("DELETE FROM audit WHERE n <= (SELECT MAX(n) FROM audit) - 100000")
        self.run("DELETE FROM conns WHERE started<?", now() - audit_days * 86400)
        self.run("DELETE FROM devices WHERE approved=0 AND owner IS NULL AND last_seen<?", now() - 14 * 86400)


def now() -> int:
    return int(time.time())


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def new_token() -> str:
    return secrets.token_urlsafe(32)


# scrypt nach OWASP: N=2^16, r=8, p=2 (64 MiB)
def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**16, r=8, p=2,
                          maxmem=140 * 1024 * 1024, dklen=32)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return salt.hex() + "$" + _scrypt(password, salt).hex()


_DUMMY = secrets.token_bytes(16).hex() + "$" + secrets.token_bytes(32).hex()
_slots = asyncio.Semaphore(2)


async def check_password(password: str, stored: str | None) -> bool:
    """Rechnet auch bei unbekannten Benutzern, damit die Antwortzeit nichts verrät."""
    salt, want = (stored or _DUMMY).split("$")
    async with _slots:
        got = await asyncio.to_thread(_scrypt, password[:1024], bytes.fromhex(salt))
    return hmac.compare_digest(got.hex(), want) and stored is not None


class Box:
    """Verschlüsselt Adressbuch-Einträge (sie enthalten Passwort-Hashes der Geräte)."""

    def __init__(self, key: str) -> None:
        try:
            self.f = Fernet(key.encode())
        except ValueError as exc:
            raise SystemExit("secrets/data_key fehlt oder ist ungültig (setup.sh ausführen)") from exc

    def seal(self, obj: dict) -> bytes:
        return self.f.encrypt(json.dumps(obj).encode())

    def open(self, blob: bytes) -> dict:
        return json.loads(self.f.decrypt(blob))


class Recent:
    """Merkt sich Werte für kurze Zeit."""

    def __init__(self) -> None:
        self.data: dict[tuple, float] = {}

    def add(self, kind: str, value, seconds: int) -> None:
        t = time.monotonic()
        if len(self.data) > 5000:
            self.data = {k: v for k, v in self.data.items() if v > t}
        if value and len(self.data) < 20000:
            self.data[kind, value] = t + seconds

    def has(self, kind: str, value) -> bool:
        return self.data.get((kind, value), 0) > time.monotonic()


class Limiter:
    def __init__(self) -> None:
        self.hits: dict[str, deque] = {}

    def allow(self, key: str, limit: int, window: int) -> bool:
        t = time.monotonic()
        if len(self.hits) > 20000:
            self.hits = {k: q for k, q in self.hits.items() if q and q[-1] > t - 900}
            if len(self.hits) > 20000:
                return False
        q = self.hits.setdefault(key, deque())
        while q and q[0] <= t - window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(t)
        return True
