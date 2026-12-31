# SPDX-License-Identifier: AGPL-3.0-only
"""Aufträge an den Dienst auf dem Server (Update, Versionsprüfung, Backup, Wiederherstellen, Löschen).

Der Container legt nur eine Datei mit festem Namen an. Für Wiederherstellen und Löschen stehen darin
Namen von Backups, die der Dienst streng prüft. Alles andere legt job-runner.sh fest.
"""
import contextlib
import os
import re
import time
from pathlib import Path

VERSION = "1.0.2"
JOBS = ("update", "check", "rustdesk", "system", "all", "backup", "restore", "delete")
PAUSE = {"update": 300, "backup": 300, "rustdesk": 300, "system": 300, "all": 300, "restore": 60, "check": 30}  # Mindestabstand, wie in job-runner.sh
INBOX = Path(os.environ.get("CONTROL_IN", "/control/in"))
OUTBOX = Path(os.environ.get("CONTROL_OUT", "/control/out"))
BACKUP_NAME = re.compile(r"control-panel-[0-9-]{10,20}\.rcpbackup")


def _read(name: str, limit: int = 20000) -> str:
    try:
        with open(OUTBOX / name, "rb") as f:
            f.seek(max(0, f.seek(0, os.SEEK_END) - limit))  # bei langen Ausgaben zählt das Ende
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def status(job: str = "update") -> dict:
    lines = dict(x.split("=", 1) for x in _read(f"{job}.status").splitlines() if "=" in x)
    times = {k: int(lines[k]) if lines.get(k, "").isdigit() else 0 for k in ("started", "finished")}
    state = lines.get("state", "")
    if state == "running" and time.time() - times["started"] > (85 if job == "all" else 40) * 60:  # z. B. Server neu gestartet
        state, times["finished"] = "failed", times["started"]
    if age := waiting(job):
        # Der Dienst beginnt sofort, ausser er arbeitet noch an etwas anderem
        other = any(_read(f"{j}.status").startswith("state=running") for j in JOBS if j != job)
        state = "stuck" if age > 120 and not other else "waiting"
    return {"ready": bool(_read("enabled")), "state": state, **times,
            "busy": state in ("waiting", "running"),
            "soon": time.time() - times["started"] < PAUSE.get(job, 0),
            "log": "".join(c for c in _read(f"{job}.log") if c.isprintable() or c == "\n")}


def waiting(job: str) -> float:
    """Alter eines noch nicht begonnenen Auftrags in Sekunden, sonst 0."""
    try:
        return max(1.0, time.time() - (INBOX / job).stat().st_mtime)
    except OSError:
        return 0


def withdraw(job: str) -> None:
    with contextlib.suppress(OSError):
        (INBOX / job).unlink()


def request(job: str = "update", names: list[str] | None = None, versions: bool = False) -> bool:
    if job not in JOBS or not all(BACKUP_NAME.fullmatch(n) for n in names or ()):
        return False
    try:
        draft = INBOX / f".{job}"
        draft.write_text("".join(f"{n}\n" for n in names or ()) + ("versionen\n" if versions else ""))
        draft.rename(INBOX / job)  # erst vollständig, dann sichtbar
        return True
    except OSError:
        return False


def release() -> dict:
    """Ergebnis der letzten Versionsprüfung. Leer, solange der Ordner nicht mit GitHub verbunden ist."""
    lines = dict(x.split("=", 1) for x in _read("release").splitlines() if "=" in x)
    out = {k: "".join(c for c in lines.get(k, "") if c.isalnum() or c in ".-")[:40]
           for k in ("version", "commit", "running")}
    if not out["commit"]:
        return {}
    return {**out, "new": out["commit"] != out["running"],
            "time": int(lines["time"]) if lines.get("time", "").isdigit() else 0}


def server_release() -> dict:
    """Installierte und neuste Version von hbbs und hbbr, geschrieben von rustdesk-version.sh."""
    lines = dict(x.split("=", 1) for x in _read("rustdesk").splitlines() if "=" in x)
    out = {k: "".join(c for c in lines.get(k, "") if c.isalnum() or c in ".-")[:40]
           for k in ("installed", "latest")}
    if not lines:
        return {}
    return {**out, "known": lines.get("new") in ("0", "1"), "new": lines.get("new") == "1",
            "time": int(lines["time"]) if lines.get("time", "").isdigit() else 0}


def system() -> dict:
    """Offene Linux-Updates des Servers, geschrieben von system-update.sh."""
    lines = dict(x.split("=", 1) for x in _read("system").splitlines() if "=" in x)
    if not lines:
        return {}
    return {"name": "".join(c for c in lines.get("system", "") if c.isalnum() or c in " ./-")[:60],
            "reboot": lines.get("reboot") == "1", **{
                k: int(lines[k]) if lines.get(k, "").isdigit() else 0
                for k in ("pending", "security", "held", "time")}}


def manages_rustdesk() -> bool:
    """Hat install.sh auch den RustDesk-Server eingerichtet?"""
    return bool(_read("rustdesk-managed"))


def versions(name: str) -> dict:
    """Was beim Backup lief, geschrieben von job-runner.sh. Leer, wenn die Angaben fehlen."""
    lines = dict(x.split("=", 1) for x in _read(f"backups/{name}.versionen").splitlines() if "=" in x)
    out = {k: "".join(c for c in lines.get(k, "") if c.isalnum() or c in " ./-")[:60]
           for k in ("panel", "rustdesk", "system")}
    if not any(out.values()):
        return {}
    return {**out, "code": bool(re.fullmatch("[0-9a-f]{40}", lines.get("commit", ""))),
            "possible": bool(lines.get("commit") or lines.get("digest"))}


def backups() -> list[dict]:
    """Fertige, verschlüsselte Backups des Dienstes, neueste zuerst."""
    out = []
    try:
        for path in (OUTBOX / "backups").iterdir():
            if BACKUP_NAME.fullmatch(path.name) and path.is_file():
                info = path.stat()
                out.append({"name": path.name, "size": info.st_size, "time": int(info.st_mtime),
                            "versions": versions(path.name)})
    except OSError:
        return []
    return sorted(out, key=lambda b: b["name"], reverse=True)


def backup_file(name: str) -> bytes | None:
    if not BACKUP_NAME.fullmatch(name):
        return None
    try:
        return (OUTBOX / "backups" / name).read_bytes()
    except OSError:
        return None


def built() -> int:
    try:
        return int(Path("/srv/built").stat().st_mtime)
    except OSError:
        return 0
