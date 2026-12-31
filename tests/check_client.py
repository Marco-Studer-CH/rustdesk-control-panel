"""Prüft, ob sich die Schnittstelle des RustDesk-Clients geändert hat (GitHub, Zweig master).

Aufruf: python tests/check_client.py [Verzeichnis mit RustDesk-Quellcode]
Vergleicht die aufgerufenen API-Pfade und die Feldnummern, auf die sich das Gateway verlässt.
"""
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
CLIENT = "https://raw.githubusercontent.com/rustdesk/rustdesk/master/"
PROTO = "https://raw.githubusercontent.com/rustdesk/hbb_common/main/protos/rendezvous.proto"
FILES = ("flutter/lib/models/ab_model.dart", "flutter/lib/models/group_model.dart",
         "flutter/lib/models/user_model.dart", "src/hbbs_http/account.rs", "src/hbbs_http/sync.rs")
# Bekannte Pfade ohne eigene Route: alte Clients oder Funktionen, die es hier nicht gibt
# switch-grant: «Seiten wechseln» ohne eigene Anmeldung, der Client arbeitet auch ohne Antwort weiter
KNOWN = {"/api/ab", "/api/switch-grant"}
FIELDS = {"PunchHoleRequest": {"id": 1, "token": 5}, "RequestRelay": {"id": 1, "uuid": 2, "token": 8},
          "RegisterPk": {"id": 1, "uuid": 2, "pk": 3}, "RelayResponse": {"refuse_reason": 6},
          "RendezvousMessage": {"punch_hole_request": 8, "punch_hole_response": 11, "register_pk": 15,
                                "register_pk_response": 16, "request_relay": 18, "relay_response": 19,
                                "online_request": 23, "ice_candidate": 29}}


def read(path: str, root: str) -> str:
    if root:
        base = "libs/hbb_common/protos/rendezvous.proto" if path == PROTO else path
        return (Path(root) / base).read_text("utf-8")
    with urllib.request.urlopen(path if "//" in path else CLIENT + path, timeout=30) as reply:  # nosec B310
        return reply.read().decode()


def main(root: str = "") -> int:
    source = (Path(__file__).parent.parent / "app" / "main.py").read_text("utf-8")
    routes = {re.sub(r"/\{.*", "", r) for r in re.findall(r'Route\("(/api/[^"]+)"', source)}
    problems, seen = [], set()
    for name in FILES:
        seen |= {p.rstrip("/") for p in re.findall(r"/api/[a-zA-Z][\w/-]*", read(name, root))}
    problems += [f"Neuer API-Pfad im Client: {p}" for p in sorted(seen - routes - KNOWN)]
    if len(seen) < 10:
        problems.append("Zu wenige API-Pfade gefunden, der Client wurde wohl umgebaut")
    proto = read(PROTO, root)
    for message, fields in FIELDS.items():
        found = re.search(rf"message {message}\s*\{{(.*?)\n\}}", proto, re.S)
        for field, number in fields.items():
            if not found or not re.search(rf"\b{field}\s*=\s*{number}\s*;", found[1]):
                problems.append(f"Protokoll geändert: {message}.{field} ist nicht mehr {number}")
    print("\n".join(problems) or f"Unverändert: {len(seen)} API-Pfade, Protokollfelder passen")
    return bool(problems)


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:2]))
