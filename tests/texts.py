"""Sammelt alle Texte der Oberfläche, damit keiner ohne Übersetzung bleibt."""
import ast
import re
from pathlib import Path

from app import i18n

APP = Path(i18n.__file__).parent
# Namen, Fachbegriffe und Technik, die in beiden Sprachen gleich sind
SAME = {"/admin", "hbbs -r", "RustDesk Control Panel", "RustDesk", "ID", "IP", "2FA", "Admin", "Status", "Name", "Version", "Update", "EN", "DE", "OK",
        "Port", "online", "offline", "Reverse Proxy", "Details", "Microsoft 365", "./restore.sh DATEI", "https", "MB", "/konto",
        "WebSocket", "8443", "https://", "Exchange Online", "./install-service.sh", "./update.sh", "./install.sh -connect",
        "custom-cert/mail-ca.pem", "control/papierkorb", "data/id_ed25519.pub", "SMTP.SendAsApp", "Terminal", "RustDesk-Server"}


def templates() -> set[str]:
    out = set()
    for path in sorted((APP / "templates").glob("*.html")):
        source = path.read_text("utf-8")
        for part, code in i18n.pieces(source):
            if not code:
                out.add(" ".join(part.split()))
            elif part.startswith("<"):
                out |= set(re.findall(r'(?:data-label|aria-label|placeholder)="([^"{]+)"', part))
        for expr in re.findall(r"\{[{%].*?[%}]\}", source, re.S):
            out |= {q for q in i18n.QUOTED.findall(expr) if " if " not in q and " else " not in q and re.search(r"[A-ZÄÖÜäöü ]", q) and "/" not in q and "%" not in q
                    or q in ("lokal", "online", "offline")}
    return {t for t in out if re.search(r"[^\W\d_]{2}", t) and "$sp" not in t}


def python() -> set[str]:
    """Meldungen aus fail(), message(), Refused(), event() und den Tabellen mit Beschriftungen."""
    out = set()
    def text(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
        return None
    names = {"fail", "message", "MailError", "CertError", "OidcError", "tr", "refusal", "event"}
    for path in sorted(APP.glob("*.py")):
        if path.name in ("cert.py", "backup.py", "serve.py"):
            continue
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", getattr(node.func, "attr", ""))
                if name in names:
                    out |= {t for a in node.args if (t := text(a))}
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") in ("KINDS", "ACTS", "FIELDS", "EVENTS", "CONNECTIONS"):
                out |= {text(v) for v in getattr(node.value, "values", ())} - {None}
            if isinstance(node, ast.Tuple) and len(node.elts) == 2 and path.name == "proxycheck.py" and (t := text(node.elts[1])):
                out.add(t)
    return {t for t in out if re.search(r"[^\W\d_]{3}", t) and (" " in t or t[0].isupper())}


def missing() -> list[str]:
    return sorted((templates() | python()) - set(i18n.EN) - SAME)


if __name__ == "__main__":
    print("\n".join(missing()))
