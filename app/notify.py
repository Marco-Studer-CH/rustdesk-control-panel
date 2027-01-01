# SPDX-License-Identifier: AGPL-3.0-only
"""Benachrichtigungen, Zustandsprüfungen und der Zeitplan für Backups."""
import asyncio
import contextlib
import logging
import os
import socket
import ssl
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import certifi
from cryptography import x509

from . import hostjobs, mail
from . import main as m
from .core import now
from .i18n import tr

log = logging.getLogger("panel")
EVENTS = {
    "device": "Neues Gerät wartet auf Freigabe",
    "logins": "Viele fehlgeschlagene Anmeldungen",
    "conflict": "Gerät mit falscher Kennung oder ID-Konflikt",
    "outside": "Anmeldung an der Verwaltung aus dem Internet",
    "cert": "Zertifikat läuft bald ab",
    "server": "RustDesk-Server nicht erreichbar",
    "update": "Update fehlgeschlagen",
    "backup": "Backup oder Wiederherstellung fehlgeschlagen",
}
# Ereignisse, die eine gespeicherte Auswahl ohne "known" schon kannte
OLD = ("device", "logins", "conflict", "cert", "server", "update", "backup")
LABELS = {"update": "Update", "backup": "Backup", "restore": "Wiederherstellung",
          "rustdesk": "Update des RustDesk-Servers", "system": "Linux-Update"}
WAIT = (60, 300, 1800, 7200, 21600)  # Abstände zwischen den Versuchen
down: dict[str, int] = {}
# (Proxy, Domain) > (Ablaufdatum, öffentlich vertrauenswürdig)
proxy_certs: dict[tuple[str, str], tuple[int, bool]] = {}
recheck = True


def settings() -> dict | None:
    raw = m.db.setting("mail")
    return m.box.open(raw) if raw else None


def enabled(event: str) -> bool:
    raw = m.db.setting("events")
    if raw and event not in m.box.open(raw).get("known", OLD):
        return True  # kam mit einer neueren Version dazu
    return event in (m.box.open(raw)["on"] if raw else EVENTS)


def queue(subject: str, body: str, file: str = "") -> None:
    if settings():
        m.db.run("INSERT INTO outbox(created,due,subject,body,file) VALUES(?,?,?,?,?)",
                 now(), now(), subject, body, file)


def event(kind: str, body: str, key: str = "", every: int = 3600, output: str = "") -> None:
    """Meldet ein Ereignis, je Schlüssel höchstens einmal pro Zeitraum."""
    if (enabled(kind) and settings() and m.limiter.allow(f"mail|{kind}|{key}", 1, every)
            and m.limiter.allow("mailall", 30, 3600)):
        lang = m.cfg.language  # nicht die Sprache dessen, der das Ereignis auslöst
        queue(f"[{m.cfg.host}] {tr(EVENTS[kind], lang)}",
              f"{tr(body, lang)}\n\n{output}{tr('Verwaltung', lang)}: {m.cfg.public_url}/admin\n"
              f"{tr('Zeit', lang)}: {m.local_time(now())}\n")


def failed_login(ip: str) -> None:
    count = m.db.one("SELECT COUNT(*) c FROM audit WHERE kind='login_failed' AND ts>?",
                     now() - 900)["c"]
    if count >= 5:
        event("logins", f"{count} fehlgeschlagene Anmeldungen in den letzten 15 Minuten, "
                        f"zuletzt von {ip}. Einzelheiten stehen im Protokoll.")


async def send_due() -> None:
    cfg = settings()
    if not cfg:
        m.db.run("DELETE FROM outbox")
        return
    for row in m.db.all("SELECT * FROM outbox WHERE due<=? ORDER BY n LIMIT 5", now()):
        file, body = None, row["body"]
        if row["file"]:
            data = await asyncio.to_thread(hostjobs.backup_file, row["file"])
            if data and len(data) <= mail.MAX_FILE:
                file = (row["file"], data)
            else:
                body = tr("Die Datei ist zu gross für eine E-Mail. Lade sie in der Verwaltung unter "
                          "Backup herunter." if data else "Die Datei fehlt inzwischen.",
                          m.cfg.language) + "\n"
        try:
            await mail.send(cfg, row["subject"], body, file)
        except mail.MailError as exc:
            if row["tries"] >= len(WAIT):
                m.db.run("DELETE FROM outbox WHERE n=?", row["n"])
                m.db.log("mail_failed", "", {"reason": str(exc), "note": row["subject"]})
            else:
                m.db.run("UPDATE outbox SET tries=tries+1,due=? WHERE n=?",
                         now() + WAIT[row["tries"]], row["n"])
            m.db.set("mail_error", f"{now()} {exc}".encode())
            break  # Der Mailserver geht gerade nicht, die übrigen warten
        else:
            m.db.run("DELETE FROM outbox WHERE n=?", row["n"])
            m.db.set("mail_error", None)


async def check_servers() -> None:
    """Drei Fehlversuche in Folge (rund 3 Minuten) gelten als Ausfall."""
    for kind, name in (("id", "hbbs"), ("relay", "hbbr")):
        host, _, port = m.cfg.ws.get(kind, "").rpartition(":")
        if not host or not port.isdigit():
            continue
        try:
            async with asyncio.timeout(5):
                _, writer = await asyncio.open_connection(host, int(port))
            writer.close()
            if down.pop(name, 0) >= 3:
                m.db.log("server", "", {"info": f"{name} wieder erreichbar"})
                if enabled("server"):
                    queue(f"[{m.cfg.host}] " + tr(f"{name} ist wieder erreichbar", m.cfg.language),
                          tr(f"{name} antwortet wieder.", m.cfg.language) + "\n")
        except (OSError, TimeoutError):
            down[name] = down.get(name, 0) + 1
            if down[name] == 3:
                m.db.log("server", "", {"info": f"{name} nicht erreichbar"})
                event("server", f"{name} antwortet seit rund 3 Minuten nicht mehr. Geräte können "
                                "sich nicht verbinden.", name)


def _look(ip: str, port: int, host: str) -> tuple[int, bool]:
    """Ablaufdatum des Zertifikats, das ein Proxy für host zeigt, und ob Browser ihm vertrauen."""
    good = True
    for ctx in (ssl.create_default_context(cafile=certifi.where()), ssl.create_default_context()):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if not good:  # zweiter Versuch nur fürs Datum, es werden keine Daten übertragen
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with (socket.create_connection((ip, port), 5) as raw,
                  ctx.wrap_socket(raw, server_hostname=host) as con):
                cert = x509.load_der_x509_certificate(con.getpeercert(True))
            break
        except ssl.SSLCertVerificationError:
            good = False
    return int(cert.not_valid_after_utc.timestamp()), good


def _base() -> int:
    """Ablaufdatum des Zertifikats, das ohne hochgeladenes gilt: interne CA oder custom-cert/."""
    with contextlib.suppress(OSError, ValueError):
        raw = (Path(os.environ.get("TLS_DIR", "/tls")) / "server.crt").read_bytes()
        return int(x509.load_pem_x509_certificate(raw).not_valid_after_utc.timestamp())
    return 0


def cert_warnings() -> list[tuple[str, str]]:
    """(Schlüssel, Text) zu jedem Zertifikat, das bald abläuft oder abgelaufen ist."""
    out = []
    if m.tls.info.get("error"):
        out.append(("eigenes abgelaufen", "Das hochgeladene Zertifikat ist nicht mehr nutzbar, meist weil es abgelaufen "
                               "ist. Aktiv ist das der internen CA. Lade ein gültiges hoch."))
    elif m.tls.info and m.tls.info["days"] < 21:
        out.append(("eigenes", f"Das hochgeladene Zertifikat läuft am {m.local_time(m.tls.leaf.not_valid_after_utc.timestamp(), '%d.%m.%Y')} ab."))
    base = _base()
    if not m.tls.leaf and base and (base - now()) // 86400 < 21:
        out.append(("intern", "Das Zertifikat dieses Servers läuft bald ab oder ist abgelaufen. Erneuere es auf "
                              "dem Server mit «docker compose up -d --force-recreate» im Ordner des Control "
                              "Panels. Liegt ein eigenes in custom-cert/, ersetze es vorher."))
    for (ip, host), (until, _) in proxy_certs.items():
        days = (until - now()) // 86400
        if days < 0:
            out.append((f"{ip} {host} abgelaufen", f"Das Zertifikat auf dem Reverse Proxy {ip} für {host} ist abgelaufen. "
                                                   "Erneuere es im Proxy."))
        elif days < 14:
            out.append((f"{ip} {host}", f"Das Zertifikat auf dem Reverse Proxy {ip} für {host} läuft am "
                                        f"{m.local_time(until, '%d.%m.%Y')} ab. Normalerweise erneuert es der Proxy selbst, prüfe ihn."))
    return out


async def check_certs() -> None:
    global recheck, proxy_certs
    recheck = False
    found = {}
    port = urlsplit(m.cfg.public_url).port or 443
    for ip in m.single_proxies()[:3]:
        for host in m.cfg.hosts:
            try:
                found[ip, host] = await asyncio.to_thread(_look, ip, port, host)
            except (OSError, ValueError):  # gerade nicht erreichbar: das letzte Datum gilt weiter
                if (ip, host) in proxy_certs:
                    found[ip, host] = proxy_certs[ip, host]
    proxy_certs = found
    for key, text in cert_warnings():
        event("cert", text, key, 7 * 86400)


async def recheck_certs() -> None:
    """Beim Start und nach Änderungen an Proxy oder Domain nicht stundenlang warten."""
    if recheck:
        await check_certs()


def plan() -> dict:
    raw = m.db.setting("backup_plan")
    return m.box.open(raw) if raw else {"every": "off", "hour": 3, "mail": False}


def backup_due(cfg: dict, local: datetime, last: str) -> bool:
    day = local.strftime("%Y-%m-%d")
    return (cfg["every"] != "off" and local.hour >= cfg["hour"] and last != day
            and (cfg["every"] == "daily" or local.weekday() == 6))


def run_plan() -> None:
    cfg = plan()
    local = datetime.fromtimestamp(time.time(), m.ZONE)
    last = (m.db.setting("backup_last") or b"").decode()
    if backup_due(cfg, local, last) and hostjobs.status("backup")["ready"]:
        m.db.set("backup_last", local.strftime("%Y-%m-%d").encode())
        if not hostjobs.request("backup"):
            event("backup", "Der Auftrag konnte nicht abgelegt werden.")


def watch_jobs() -> None:
    """Meldet das Ergebnis jedes Auftrags genau einmal."""
    for job in hostjobs.JOBS:  # Reagiert der Dienst nicht, soll nichts Tage später loslaufen
        if hostjobs.waiting(job) > 600 and hostjobs.status(job)["state"] == "stuck":
            hostjobs.withdraw(job)
            m.db.log("job", "", {"info": "Der Dienst auf dem Server reagiert nicht"})
            event("backup", "Der Dienst auf dem Server reagiert nicht. Ein Auftrag wurde deshalb "
                            "zurückgezogen. Führe auf dem Server ./install-service.sh aus.", "dienst",
                  86400)
    for job in ("update", "backup", "restore", "rustdesk", "system"):
        state = hostjobs.status(job)
        if state["state"] not in ("ok", "failed") or not state["finished"]:
            continue
        mark = f"{state['state']} {state['started']}"
        if (m.db.setting(f"{job}_seen") or b"").decode() == mark:
            continue
        m.db.set(f"{job}_seen", mark.encode())
        good = state["state"] == "ok"
        m.db.log("job", "", {"info": f"{LABELS[job]} "
                                     f"{'erfolgreich' if good else 'fehlgeschlagen'}"})
        if not good:
            event({"restore": "backup", "rustdesk": "update", "system": "update"}.get(job, job), "Ende der Ausgabe:", str(state["started"]), output=state["log"][-2000:] + "\n\n")
        elif (job == "backup" and plan()["mail"]
              and hostjobs.status("restore")["finished"] < state["finished"] and (files := hostjobs.backups())):
            queue(f"[{m.cfg.host}] Backup {files[0]['name']}",
                  tr("Im Anhang liegt das verschlüsselte Backup. Zum Öffnen brauchst du das "
                     "Backup-Passwort.", m.cfg.language) + "\n", files[0]["name"])


async def loop() -> None:
    tick = 0
    while True:
        await asyncio.sleep(30)
        tick += 1
        for due, job in ((1, send_due), (2, check_servers), (1, watch_jobs), (2, run_plan),
                         (1, recheck_certs), (720, check_certs)):
            if tick % due == 0:
                try:
                    result = job()
                    if result is not None:
                        await result
                except Exception:  # Eine kaputte Prüfung darf die anderen nicht anhalten
                    log.exception("Hintergrundaufgabe %s", job.__name__)
