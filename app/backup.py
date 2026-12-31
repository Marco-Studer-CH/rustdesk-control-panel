# SPDX-License-Identifier: AGPL-3.0-only
"""Verschlüsseltes Komplett-Backup und Wiederherstellung (restore.sh)."""
import io
import os
import secrets
import sqlite3
import sys
import tarfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .core import _scrypt, _secret

MAGIC = b"RDCPBK1\n"
SETTINGS = ("API_HOST", "BIND_IP", "HTTPS_PORT", "PUBLIC_PORT", "RUSTDESK_ID_WS",
            "RUSTDESK_RELAY_WS", "OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_NAME", "OIDC_USER_GROUP",
            "OIDC_ADMIN_GROUP", "OIDC_CA_FILE", "LOCAL_LOGIN", "TOKEN_DAYS", "AUDIT_DAYS", "TZ", "UI_LANGUAGE", "COMPOSE_FILE",
            "RUSTDESK_NETWORK", "PROXY_NETWORK")
CUSTOM = Path(os.environ.get("CUSTOM_DIR", "/custom"))


class BackupError(Exception):
    pass


def _database(con: sqlite3.Connection) -> bytes:
    """Widerspruchsfreie Kopie im laufenden Betrieb, ohne gültige Anmeldungen."""
    copy = sqlite3.connect(":memory:")
    try:
        con.backup(copy)
        copy.execute("DELETE FROM sessions")
        copy.execute("DELETE FROM tokens")
        copy.execute("DELETE FROM outbox")
        copy.commit()
        copy.execute("VACUUM")
        return copy.serialize()
    finally:
        copy.close()


def create(con: sqlite3.Connection, password: str, rustdesk: bytes = b"") -> bytes:
    files = {"panel.db": _database(con), "secrets/data_key": _secret("data_key").encode(),
             "secrets/oidc_client_secret": _secret("oidc_client_secret").encode(),
             ".env": "".join(f"{k}={os.environ.get(k, '')}\n" for k in SETTINGS).encode()}
    if rustdesk:  # Ordner des RustDesk-Servers, nur beim Backup durch den Dienst
        files["rustdesk.tar.gz"] = rustdesk
    try:
        for path in sorted(CUSTOM.glob("*")):
            if path.is_file() and path.stat().st_size < 1024 * 1024:
                files[f"custom-cert/{path.name}"] = path.read_bytes()
    except OSError as exc:
        raise BackupError(f"custom-cert ist nicht lesbar: {exc.strerror}") from exc
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o600, int(time.time())
            tar.addfile(info, io.BytesIO(data))
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    return MAGIC + salt + nonce + AESGCM(_scrypt(password, salt)).encrypt(
        nonce, raw.getvalue(), MAGIC)


def read(blob: bytes, password: str) -> dict[str, bytes]:
    if not blob.startswith(MAGIC) or len(blob) < 60:
        raise BackupError("Das ist keine Backup-Datei des RustDesk Control Panels")
    salt, nonce, body = blob[8:24], blob[24:36], blob[36:]
    try:
        raw = AESGCM(_scrypt(password, salt)).decrypt(nonce, body, MAGIC)
    except InvalidTag as exc:
        raise BackupError("Passwort falsch oder Datei beschädigt") from exc
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}


def restore(blob: bytes, password: str, db_path: Path) -> dict[str, bytes]:
    files = read(blob, password)
    check = sqlite3.connect(":memory:")
    try:
        check.deserialize(files["panel.db"])
        if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise BackupError("Die Datenbank im Backup ist beschädigt")
    finally:
        check.close()
    new = db_path.with_name("restore.tmp")
    new.unlink(missing_ok=True)
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(files["panel.db"])
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for end in ("", "-wal", "-shm"):  # bisherigen Stand aufheben
        old = Path(f"{db_path}{end}")
        if old.exists():
            old.rename(f"{db_path}.vor-{stamp}{end}")
    new.rename(db_path)
    return files


def main() -> None:
    """make: RustDesk-Ordner (tar.gz) von stdin, Backup nach stdout. Sonst: Backup zurückspielen."""
    password = os.environ.get("BACKUP_PASSWORD", "")
    path = Path(os.environ.get("DB_PATH", "/data/panel.db"))
    data = sys.stdin.buffer.read()
    if sys.argv[1:] == ["make"]:
        if len(password) < 12:
            raise BackupError("Das Backup-Passwort braucht mindestens 12 Zeichen")
        con = sqlite3.connect(path)
        sys.stdout.buffer.write(create(con, password, data))
        return con.close()
    out = restore(data, password, path)
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as stream:
        for key in out:
            if key != "panel.db":
                item = tarfile.TarInfo(key)
                item.size, item.mode = len(out[key]), 0o600
                stream.addfile(item, io.BytesIO(out[key]))


if __name__ == "__main__":  # nur über job-runner.sh und restore.sh
    try:
        main()
    except (BackupError, OSError, sqlite3.Error) as exc:
        raise SystemExit(str(exc)) from exc
