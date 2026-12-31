# SPDX-License-Identifier: AGPL-3.0-only
"""Zeitbasierte Einmalcodes nach RFC 6238 (SHA-1, 6 Stellen, 30 s), wie sie jede App kennt."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code(secret: str, step: int) -> str:
    # RFC 6238 schreibt HMAC-SHA-1 vor, als MAC ist das weiterhin sicher
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(int.from_bytes(mac[at:at + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def verify(secret: str, given: str, last: int, now: float | None = None) -> int | None:
    """Liefert den Zeitschritt des Codes. Schritte bis 'last' sind verbraucht (kein Wiederholen)."""
    step = int((time.time() if now is None else now) // 30)
    given = given.replace(" ", "")
    found = None
    for s in (step - 1, step, step + 1):
        if hmac.compare_digest(code(secret, s).encode(), given.encode()) and s > last:
            found = s
    return found


def uri(secret: str, user: str) -> str:
    return (f"otpauth://totp/{quote('RustDesk Control Panel:' + user)}?secret={secret}"
            f"&issuer={quote('RustDesk Control Panel')}")


def new_recovery() -> list[str]:
    """Zehn Einmalcodes mit je 60 Bit. Gespeichert wird nur ihr Hash."""
    raw = [base64.b32encode(secrets.token_bytes(8)).decode()[:12] for _ in range(10)]
    return [f"{c[:4]}-{c[4:8]}-{c[8:]}" for c in raw]


def plain(given: str) -> str:
    return "".join(c for c in given.upper() if c.isalnum())
