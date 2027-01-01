# SPDX-License-Identifier: AGPL-3.0-only
"""Eigenständiger, zu RustDesk kompatibler API-Server."""
import asyncio
import base64
import contextlib
import csv
import fcntl
import io
import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import struct
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import segno
import websockets
from jinja2 import Environment
from markupsafe import Markup
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import (HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse,
                                 Response)
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.staticfiles import StaticFiles
from starlette.websockets import WebSocket, WebSocketDisconnect

from . import backup, gateway, hostjobs, i18n, proxycheck, totp
from .i18n import tr
from .core import (DB, Box, Config, Limiter, Recent, check_password, digest, hash_password, new_token,
                   now, same)
from .oidc import FLOW_SECONDS, Flow, Oidc, OidcError
from .weakpw import weak_password
from .tls import CertError, Tls

log = logging.getLogger("panel")
HERE = Path(__file__).parent
MAX_BODY = 256 * 1024
MAX_PEERS = 1000
MAX_TAGS = 200
MAX_PENDING = 200
WS_MAX = 64 * 1024 * 1024  # gleiche Grenze wie RustDesk
WS_PER_IP = 40
WS_WAITING = 200  # von aussen, noch ohne gültige erste Nachricht. Der Rest der 400 Plätze bleibt frei
NETS = [ipaddress.ip_network(n) for n in
        ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "::1/128")]
SESSION_SECONDS = 8 * 3600
COOKIE = "__Host-rcp_session"
FLOW_COOKIE = "__Host-rcp_flow"
DEVICE_ID = re.compile(r"[\w.\-]{1,64}")
PEER_TEXT = ("hash", "username", "hostname", "platform", "alias", "forceAlwaysRelay", "rdpPort",
             "rdpUsername", "loginName", "device_group_name", "note")
INFO_KEYS = ("hostname", "username", "os", "version", "cpu", "memory")

cfg: Config
db: DB
box: Box
oidc: Oidc
tls: Tls
proxies: list = []
internet = False  # App-Verbindung: RustDesk-Clients von aussen, Schalter unter /admin
account_outside = False  # Konto-Seite auch von aussen
admin_outside = False  # Verwaltung auch von aussen, nur mit 2FA
strict = False  # Rechte bei jeder Verbindung prüfen
limiter = Limiter()
recent = Recent()
cutting: dict[int, int] = {}  # Sitzung: seit wann wird sie getrennt? Nur für die Anzeige
cut: dict[str, set[int]] = {}  # Sitzungen, die ein Gerät beim nächsten Lebenszeichen trennt
challenges: dict[str, dict] = {}  # angefangene Anmeldungen mit 2FA
setups: dict[int, str] = {}  # noch nicht bestätigte 2FA-Schlüssel
tpls = {lang: Environment(loader=i18n.Loader(HERE / "templates", lang), autoescape=True)
        for lang in ("de", "en")}
try:
    ZONE = ZoneInfo(os.environ.get("TZ") or "Europe/Zurich")
except (ZoneInfoNotFoundError, ValueError):
    ZONE = ZoneInfo("UTC")


def local_time(ts: int, form: str = "%d.%m.%Y, %H:%M") -> str:
    return datetime.fromtimestamp(ts, ZONE).strftime(form)


KINDS = {"login": "Anmeldung", "login_failed": "Anmeldung fehlgeschlagen",
         "admin_login": "Anmeldung im Browser", "admin": "Verwaltung", "conn": "Verbindung",
         "file": "Dateiübertragung", "mail_failed": "E-Mail nicht zugestellt",
         "server": "RustDesk-Server", "job": "Update und Backup", "alarm": "Alarm", "uuid_mismatch": "Falsche Gerätekennung",
         "id_conflict": "ID-Konflikt", "ws_refused": "Zugriff abgewiesen"}
ACTS = {"approve": "Gerät freigegeben", "remove": "Gerät entfernt", "revoke": "Überall abgemeldet",
        "toggle": "Gesperrt oder entsperrt", "adduser": "Benutzer angelegt",
        "edituser": "Benutzer geändert", "deluser": "Benutzer gelöscht",
        "cert_upload": "Zertifikat hochgeladen, gültig bis", "cert_remove": "Zertifikat entfernt",
        "proxies": "Reverse Proxy geändert", "rustdesk_key": "RustDesk-Schlüssel gespeichert",
        "2fa_on": "2FA eingerichtet", "2fa_off": "2FA entfernt", "internet": "Zugriff von aussen",
        "backup": "Backup gestartet", "restore": "Wiederherstellung gestartet",
        "backup_del": "Backup gelöscht",
        "dom_add": "Domain hinzugefügt", "dom_main": "Hauptdomain gewechselt",
        "dom_del": "Domain entfernt", "update": "Update gestartet",
        "check": "Nach neuer Version gesucht", "rustdesk": "Update des RustDesk-Servers gestartet",
        "system": "Linux-Update gestartet", "all": "Update aller Komponenten gestartet", "log": "Protokoll geladen",
        "group_add": "Gruppe angelegt", "group_save": "Gruppe geändert",
        "group_del": "Gruppe gelöscht", "book_add": "Adressbuch angelegt",
        "book_save": "Adressbuch geändert", "book_del": "Adressbuch gelöscht",
        "strict": "Rechte erzwingen", "mail": "E-Mail-Versand geändert",
        "events": "Benachrichtigungen geändert", "plan": "Backup-Zeitplan geändert",
        "disconnect": "Sitzung getrennt", "assign": "Gerät zugeordnet",
        "password": "Passwort geändert", "recovery": "Wiederherstellungscode benutzt"}
FIELDS = {"user": "Benutzer", "ip": "IP", "reason": "Grund", "via": "über", "action": "Aktion",
          "peer": "Gegenstelle", "conn_id": "Verbindung", "session_id": "Sitzung", "path": "Pfad",
          "info": "Info", "type": "Art", "typ": "Art", "note": "Notiz", "peer_id": "Gegenstelle",
          "is_file": "Datei"}


CONNECTIONS = {-1: "Nicht angenommen", 0: "Fernsteuerung", 1: "Dateiübertragung",
               2: "Portweiterleitung", 3: "Kamera", 4: "Terminal"}


def describe(data: str) -> str:
    """Macht aus den gespeicherten Einzelheiten einen lesbaren Satz."""
    item = json.loads(data)
    out = []
    if "act" in item:
        act = item.pop("act")
        out.append(" ".join(x for x in (tr(ACTS.get(act, act)), tr(str(item.pop("target", "")))) if x))
    for key, value in item.items():
        if key in ("password", "admin", "2fa"):
            if value:
                out.append(tr({"password": "neues Passwort", "admin": "Admin", "2fa": "mit 2FA"}[key]))
        elif value not in ("", None):
            out.append(f"{tr(FIELDS.get(key, key))}: {tr(str(value))}")
    return "; ".join(out)


def system(name: str | None) -> str:
    """RustDesk meldet z. B. «windows / Windows 11 Pro», Handys nur «ios» oder «android»."""
    name = (name or "").split(" / ", 1)[-1].strip()
    return {"ios": "iOS", "android": "Android", "windows": "Windows", "linux": "Linux",
            "macos": "macOS"}.get(name.lower(), name)


def duration(seconds: int) -> str:
    minutes = max(0, seconds) // 60
    return f"{minutes // 60} h {minutes % 60:02d} min" if minutes >= 60 else f"{minutes} min"


for env in tpls.values():
    env.globals["now"] = now
    env.filters.update(
        system=system, zeit=local_time, lesbar=describe, dauer=duration, tr=tr,
        recht=lambda rule: tr(extra.RULES[rule]),
        art=lambda kind: tr(KINDS.get(kind, kind)),
        verbindung=lambda kind: tr(CONNECTIONS.get(kind, "Verbindung")),
        groesse=lambda n: f"{n / 1048576:.1f} MB" if n >= 1048576 else f"{max(1, n // 1024)} KB")


def text(value, limit: int = 256) -> str:
    return str(value)[:limit] if isinstance(value, (str, int, float)) else ""


def client_ip(request: Request) -> str:
    # Echte Absenderadresse der Verbindung. Header wie X-Forwarded-For zählen nie.
    return request.client.host if request.client else "?"


def fail(status: int, message: str):
    raise HTTPException(status, message)


async def body(request: Request, kind: type = dict):
    raw = bytearray()
    try:
        async with asyncio.timeout(10):
            async for chunk in request.stream():
                raw += chunk
                if len(raw) > MAX_BODY:
                    fail(413, "Anfrage zu gross")
    except TimeoutError:
        fail(408, "Zeit abgelaufen")
    try:
        data = json.loads(raw or b"{}")
    except (ValueError, RecursionError):
        fail(400, "Ungültiges JSON")
    if not isinstance(data, kind):
        fail(400, "Ungültiges Format")
    return data


async def read_form(request: Request, fields: int, files: int = 0):
    size = request.headers.get("content-length", "")
    if not (size.isascii() and size.isdigit()) or int(size) > MAX_BODY:
        fail(413, "Anfrage zu gross oder ohne Längenangabe")
    try:
        async with asyncio.timeout(10):
            return await request.form(max_files=files, max_fields=fields)
    except TimeoutError:
        fail(408, "Zeit abgelaufen")


def outside(request) -> bool:
    """Kommt die Anfrage aus dem Internet?"""
    return bool(request.scope.get("external"))


def via(request) -> str:
    """Über welche Domain kommt die Anfrage? Zeigt beim Domainwechsel, wer noch fehlt."""
    host = request.headers.get("host", "").lower().rsplit(":", 1)[0]
    return host if host in cfg.hosts else ""


def ipkey(ip: str) -> str:
    """Bei IPv6 zählt das /64-Netz, denn ein Anschluss hat Milliarden Adressen."""
    return ip if ":" not in ip else str(ipaddress.ip_network(ip + "/64", strict=False))


def throttle(request: Request, name: str, limit: int, window: int) -> None:
    if not limiter.allow(f"{name}|{ipkey(client_ip(request))}", limit, window):
        fail(429, "Zu viele Anfragen")


# ---------- Benutzer und Tokens ----------

def payload(user) -> dict:
    return {"name": user["name"], "display_name": user["display"], "email": user["email"],
            "note": "", "status": 0 if user["disabled"] else 1,
            "is_admin": bool(user["is_admin"]), "info": {}}


def auth(request: Request):
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        fail(401, "Nicht angemeldet")
    user = db.one("SELECT u.*, t.device FROM tokens t JOIN users u ON u.id=t.user_id "
                  "WHERE t.hash=? AND t.expires>? AND u.disabled=0", digest(token), now())
    if not user:
        fail(401, "Nicht angemeldet")
    recent.add("ip", ipkey(client_ip(request)), 3600)
    db.run("UPDATE devices SET last_seen=?,ip=?,domain=? WHERE id=? AND owner=?", now(),
           client_ip(request), via(request), user["device"], user["id"])
    return user


def login_info(data: dict) -> dict:
    """Name und System aus der Anmeldung. Von iPhones kommt sonst nichts, sie melden sich nie."""
    info = data.get("deviceInfo") if isinstance(data.get("deviceInfo"), dict) else {}
    return {"hostname": text(info.get("name"), 128), "os": text(info.get("os"), 64)}


def viewer(info: dict) -> bool:
    """iPhone und iPad können nur steuern, nicht gesteuert werden."""
    return info.get("os", "").lower() == "ios"


def issue(request: Request, user, device: str, uuid: str, info: dict) -> dict:
    token = new_token()
    recent.add("ip", ipkey(client_ip(request)), 3600)
    db.run("INSERT INTO tokens VALUES(?,?,?,?)", digest(token), user["id"], device,
           now() + cfg.token_days * 86400)
    if DEVICE_ID.fullmatch(device) and len(uuid) >= 8:
        if db.run("INSERT OR IGNORE INTO devices(id,uuid,first_seen,last_seen,ip) "
                  "VALUES(?,?,?,?,?)", device, digest(uuid), now(), now(),
                  client_ip(request)).rowcount:
            notify.event("device", f"{user['name']} hat sich auf dem neuen Gerät {device} "
                                   f"angemeldet (IP {client_ip(request)}).", device, 86400)
    # Ein Gerät ohne Besitzer gehört dem, der sich darauf anmeldet - nur mit passender uuid.
    db.run("UPDATE devices SET owner=? WHERE id=? AND uuid=? AND owner IS NULL",
           user["id"], device, digest(uuid))
    # Nur ergänzen, wenn das Gerät selbst noch nichts Genaueres gemeldet hat
    db.run("UPDATE devices SET info=? WHERE id=? AND uuid=? AND json_extract(info,'$.version') "
           "IS NULL", json.dumps(info, ensure_ascii=False), device, digest(uuid))
    return {"type": "access_token", "access_token": token, "user": payload(user)}


async def verify_local(request: Request, name: str, password: str):
    if not cfg.local_login:
        fail(403, "Lokale Anmeldung ist deaktiviert")
    ext = outside(request)
    where, window = ("ext", 900) if ext else ("int", 300)
    throttle(request, "login", 10, window)
    # Eigene Zähler für innen und aussen: Angriffe von aussen sperren intern niemanden aus.
    if (not limiter.allow(f"loginname|{where}|{name.lower()[:64]}", 10, window)
            or ext and not limiter.allow("loginext", 60, 300)):
        fail(429, "Zu viele Anfragen")
    user = db.one("SELECT * FROM users WHERE name=? AND pw IS NOT NULL AND disabled=0", name)
    if not await check_password(password, user["pw"] if user else None):
        db.log("login_failed", "", {"user": name[:64], "ip": client_ip(request)})
        notify.failed_login(client_ip(request))
        fail(401, "Benutzername oder Passwort falsch")
    if ext and user["is_admin"] and not user["totp"]:
        fail(403, "Admin-Konten brauchen von aussen einen zweiten Faktor")
    return user


def check_totp(request: Request, user, given: str) -> None:
    if not limiter.allow(f"totp|{user['id']}", 10, 900):
        fail(429, "Zu viele Anfragen")
    if len(totp.plain(given)) == 12:  # Wiederherstellungscode, gilt genau einmal
        if db.run("DELETE FROM recovery WHERE user_id=? AND hash=?", user["id"],
                  digest(totp.plain(given))).rowcount:
            db.log("admin", "", {"user": user["name"], "act": "recovery", "target": "",
                                 "ip": client_ip(request)})
            return
        given = ""
    step = totp.verify(box.open(user["totp"])["secret"], given[:12], user["totp_step"])
    # Den Schritt atomar einlösen: bei gleichzeitigen Anmeldungen darf nur eine denselben Code
    # verbrauchen. Die Bedingung totp_step<? verhindert, dass ein veraltet gelesener Stand zweimal gilt.
    if step is None or not db.run("UPDATE users SET totp_step=? WHERE id=? AND totp_step<?",
                                  step, user["id"], step).rowcount:
        db.log("login_failed", "", {"user": user["name"], "ip": client_ip(request), "2fa": True})
        notify.failed_login(client_ip(request))
        fail(401, "2FA-Code falsch oder schon benutzt")


def oidc_user(claims: dict):
    groups = claims.get("groups") or []
    groups = groups if isinstance(groups, list) else []
    is_admin = bool(cfg.admin_group) and cfg.admin_group in groups
    if cfg.user_group and cfg.user_group not in groups and not is_admin:
        raise OidcError("Dein Konto hat keinen Zugriff auf diesen Dienst")
    iss, sub = claims["iss"], claims["sub"]
    display, email = text(claims.get("name"), 128), text(claims.get("email"), 254)
    user = db.one("SELECT * FROM users WHERE iss=? AND sub=?", iss, sub)
    if user:
        if user["disabled"]:
            raise OidcError("Dieses Konto ist gesperrt")
        db.run("UPDATE users SET display=?,email=?,is_admin=? WHERE id=?",
               display, email, int(is_admin), user["id"])
    else:
        # Verknüpft wird nur über iss+sub, nie über den Namen: sonst liesse sich ein
        # lokales Konto durch einen gleichnamigen authentik-Benutzer übernehmen.
        name = text(claims.get("preferred_username"), 64) or "user"
        if db.one("SELECT 1 FROM users WHERE name=?", name):
            name = f"{name[:55]}-{digest(iss + sub)[:8]}"
        db.run("INSERT INTO users(name,display,email,is_admin,iss,sub,created) "
               "VALUES(?,?,?,?,?,?,?)", name, display, email, int(is_admin), iss, sub, now())
    return db.one("SELECT * FROM users WHERE iss=? AND sub=?", iss, sub)


# ---------- Client-API: Anmeldung ----------

async def login_options(request: Request):
    return JSONResponse([f"oidc/{cfg.oidc_name}"] if cfg.oidc else [])


async def login(request: Request):
    data = await body(request)
    kind = data.get("type", "account")
    if kind in ("email_code", "tfa_code"):  # zweiter Schritt, so nennt ihn der Client
        return await login_2fa(request, data)
    if kind != "account":
        fail(400, "Anmeldeart nicht unterstützt")
    user = await verify_local(request, text(data.get("username"), 64),
                              text(data.get("password"), 1024))
    device, uuid = text(data.get("id"), 64), text(data.get("uuid"))
    if user["totp"]:
        for key in [k for k, c in challenges.items() if c["until"] < time.monotonic()]:
            del challenges[key]
        if len(challenges) >= 500:
            fail(429, "Zu viele Anfragen")
        secret = new_token()
        challenges[secret] = {"user": user["id"], "device": device, "uuid": uuid, "tries": 0,
                              "info": login_info(data),
                              "until": time.monotonic() + 300}
        return JSONResponse({"type": "email_check", "tfa_type": "tfa_check", "secret": secret,
                             "user": {"name": user["name"], "info": {}}})
    db.log("login", device, {"user": user["name"], "ip": client_ip(request)})
    return JSONResponse(issue(request, user, device, uuid, login_info(data)))


async def login_2fa(request: Request, data: dict):
    throttle(request, "login2fa", 20, 300)
    secret = text(data.get("secret"), 64)
    item = challenges.get(secret)
    if not item or item["until"] < time.monotonic() or item["tries"] >= 5:
        challenges.pop(secret, None)
        fail(401, "Anmeldung abgelaufen, bitte neu beginnen")
    item["tries"] += 1
    user = db.one("SELECT * FROM users WHERE id=? AND disabled=0 AND totp IS NOT NULL",
                  item["user"])
    if (not user or not same(item["device"], text(data.get("id"), 64))
            or not same(item["uuid"], text(data.get("uuid")))):
        fail(401, "Anmeldung abgelaufen, bitte neu beginnen")
    check_totp(request, user, text(data.get("tfaCode"), 20))
    challenges.pop(secret, None)
    db.log("login", item["device"], {"user": user["name"], "ip": client_ip(request), "2fa": True})
    return JSONResponse(issue(request, user, item["device"], item["uuid"], item["info"]))


async def logout(request: Request):
    auth(request)
    token = request.headers["authorization"].partition(" ")[2]
    db.run("DELETE FROM tokens WHERE hash=?", digest(token))
    return PlainTextResponse("")


async def current_user(request: Request):
    return JSONResponse(payload(auth(request)))


async def oidc_auth(request: Request):
    if not cfg.oidc:
        fail(404, "OIDC ist nicht eingerichtet")
    throttle(request, "oidc", 20, 300)
    data = await body(request)
    info = login_info(data)
    flow = oidc.add(Flow("device", client_ip(request), text(data.get("id"), 64),
                         text(data.get("uuid")), info["hostname"], info["os"]))
    return JSONResponse({"code": flow.poll, "url": f"{cfg.public_url}/oidc/start?f={flow.start}"})


async def oidc_query(request: Request):
    flow = oidc.find("poll", request.query_params.get("code", ""))
    if (not flow or not same(flow.device, request.query_params.get("id", "")[:64])
            or not same(flow.uuid, request.query_params.get("uuid", "")[:256])):
        return JSONResponse({"error": "Anmeldung abgelaufen"})
    if flow.denied:
        oidc.drop(flow)
        return JSONResponse({"error": "Anmeldung abgelehnt"})
    if flow.user_id is None:
        return JSONResponse({"error": "No authed oidc is found"})  # vom Client erwarteter Text
    oidc.drop(flow)
    user = db.one("SELECT * FROM users WHERE id=? AND disabled=0", flow.user_id)
    if not user:
        return JSONResponse({"error": "Anmeldung abgelehnt"})
    db.log("login", flow.device, {"user": user["name"], "ip": flow.ip, "via": cfg.oidc_name})
    return JSONResponse(issue(request, user, flow.device, flow.uuid,
                              {"hostname": flow.label, "os": flow.os}))


# ---------- Anmeldung im Browser ----------

def page(name: str, status: int = 200, **ctx) -> HTMLResponse:
    html = tpls[i18n.current()].get_template(name).render(
        cfg=cfg, lang=i18n.current(), version=hostjobs.VERSION, **ctx)
    return HTMLResponse(html, status)


def message(title: str, msg: str, status: int = 200, back: str = "") -> HTMLResponse:
    return page("message.html", status, title=tr(title), message=tr(msg), back=back)


def came_from(request: Request) -> str:
    """Seite, von der die Anfrage kam. Nur eigene Seiten, sonst die Startseite des Bereichs."""
    path = request.url.path
    home = "/konto" if path.startswith("/konto") else "/admin"
    try:
        ref = urlsplit(request.headers.get("referer", ""))
    except ValueError:
        return home
    if (ref.netloc == request.headers.get("host", "") and (ref.path != path or request.method == "POST")
            and re.fullmatch(r"/(admin|konto)(/[A-Za-z0-9/_-]*)?", ref.path)):
        return ref.path
    return home


def set_cookie(resp, name: str, value: str, age: int) -> None:
    resp.set_cookie(name, value, max_age=age, path="/", secure=True, httponly=True,
                    samesite="lax")


async def oidc_start(request: Request):
    throttle(request, "oidcstart", 30, 300)
    flow = oidc.find("start", request.query_params.get("f", ""))
    if not flow or flow.browser:
        return message("Link ungültig", "Der Link ist abgelaufen oder wurde schon benutzt.", 400)
    try:
        url = await oidc.authorize_url(flow)
    except OidcError as exc:
        return message("Anmeldung nicht möglich", str(exc), 502)
    flow.browser = new_token()
    resp = RedirectResponse(url, 302)
    set_cookie(resp, FLOW_COOKIE, flow.browser, FLOW_SECONDS)
    return resp


async def oidc_callback(request: Request):
    q = request.query_params
    flow = oidc.find("state", q.get("state", ""))
    if (not flow or not flow.browser or flow.candidate is not None
            or not same(flow.browser, request.cookies.get(FLOW_COOKIE, ""))):
        return message("Anmeldung ungültig", "Bitte die Anmeldung neu starten.", 400)
    flow.state = ""  # nur einmal verwendbar
    try:
        if "code" not in q:
            raise OidcError("Der Anbieter hat die Anmeldung abgelehnt")
        user = oidc_user(await oidc.claims(flow, q["code"]))
    except OidcError as exc:
        flow.denied = True
        db.log("login_failed", flow.device, {"reason": str(exc), "ip": client_ip(request)})
        return message("Anmeldung fehlgeschlagen", str(exc), 403, "/admin" if flow.kind == "admin" else "")
    flow.candidate = user["id"]
    if flow.kind == "admin":
        oidc.drop(flow)
        return open_session(request, user)
    # Schutz vor untergeschobenen Links: Der Mensch bestätigt, welches Gerät Zugriff erhält.
    return page("confirm.html", flow=flow, user=user)


async def oidc_confirm(request: Request):
    check_origin(request)
    form = await read_form(request, fields=5)
    flow = oidc.find("start", str(form.get("f", "")))
    if (not flow or flow.candidate is None or flow.user_id is not None or flow.denied
            or not same(flow.browser, request.cookies.get(FLOW_COOKIE, ""))
            or not same(flow.csrf, str(form.get("csrf", "")))):
        return message("Anmeldung ungültig", "Bitte die Anmeldung neu starten.", 400)
    if form.get("ok") != "1":
        flow.denied = True
        return message("Abgelehnt", "Das Gerät hat keinen Zugriff erhalten.")
    flow.user_id = flow.candidate
    return message("Angemeldet", "Du kannst dieses Fenster schliessen.")


# ---------- Client-API: Geräte und Protokoll ----------

def device_check(request: Request, data: dict, create: bool):
    """Bindet jede Geräte-ID beim ersten Kontakt an ihre uuid. Eine andere uuid ändert nichts."""
    did, uuid = text(data.get("id"), 65), text(data.get("uuid"))
    if not DEVICE_ID.fullmatch(did) or len(uuid) < 8:
        fail(400, "Ungültige Geräteangaben")
    dev = db.one("SELECT * FROM devices WHERE id=?", did)
    if dev and not same(dev["uuid"], digest(uuid)):
        db.run("UPDATE devices SET mismatches=mismatches+1 WHERE id=?", did)
        if limiter.allow("mismatch|" + did, 1, 3600):
            db.log("uuid_mismatch", did, {"ip": client_ip(request)})
            notify.event("conflict", f"Ein anderes Gerät gibt sich als {did} aus "
                                     f"(IP {client_ip(request)}).", did, 86400)
        fail(403, "Geräte-ID ist an ein anderes Gerät gebunden")
    if not dev and create:
        if db.one("SELECT COUNT(*) c FROM devices WHERE approved=0 AND owner IS NULL")["c"] >= MAX_PENDING:
            fail(429, "Zu viele nicht freigegebene Geräte")
        db.run("INSERT INTO devices(id,uuid,first_seen,last_seen,ip) VALUES(?,?,?,?,?)",
               did, digest(uuid), now(), now(), client_ip(request))
        notify.event("device", f"Gerät {did} mit IP {client_ip(request)} meldet sich zum ersten "
                               "Mal. Vergleiche die ID mit der Anzeige auf dem Gerät.", did, 86400)
        dev = db.one("SELECT * FROM devices WHERE id=?", did)
    return dev


def track(dev, data: dict, ip: str) -> None:
    """Führt Buch über laufende Sitzungen, aus den Meldungen des gesteuerten Geräts."""
    conn = data.get("conn_id")
    if type(conn) is not int or not 0 <= conn < 2**31:
        return
    row = db.one("SELECT n FROM conns WHERE device=? AND conn=? AND ended IS NULL", dev["id"], conn)
    if data.get("action") == "close":
        db.run("UPDATE conns SET ended=? WHERE device=? AND conn=? AND ended IS NULL", now(),
               dev["id"], conn)
        return
    if data.get("action") == "new" or not row:
        db.run("UPDATE conns SET ended=? WHERE device=? AND conn=? AND ended IS NULL", now(),
               dev["id"], conn)
        row = {"n": db.run("INSERT INTO conns(device,conn,ip,started) VALUES(?,?,?,?)", dev["id"],
                           conn, text(data.get("ip"), 64), now()).lastrowid}
    peer = data.get("peer")
    if isinstance(peer, list) and len(peer) == 2:
        kind = data.get("type")
        db.run("UPDATE conns SET peer=?,peer_name=?,type=? WHERE n=?", text(peer[0], 64),
               text(peer[1], 128), kind if type(kind) is int and kind in CONNECTIONS else 0, row["n"])


def alive(dev, conns) -> list[int]:
    """Beendet verschwundene Sitzungen. Liefert die, die das Gerät jetzt trennen soll."""
    conns = [c for c in conns[:200] if type(c) is int] if isinstance(conns, list) else []
    for row in db.all("SELECT n,conn FROM conns WHERE device=? AND ended IS NULL AND started<?",
                      dev["id"], now() - 15):
        if row["conn"] not in conns:
            db.run("UPDATE conns SET ended=? WHERE n=?", now(), row["n"])
    return [c for c in cut.pop(dev["id"], ()) if c in conns]


async def heartbeat(request: Request):
    throttle(request, "device", 600, 60)
    data = await body(request)
    dev = device_check(request, data, create=False)
    if not dev:
        return JSONResponse({} if outside(request) else {"sysinfo": True})
    db.run("UPDATE devices SET last_seen=?,ip=?,domain=? WHERE id=?", now(), client_ip(request),
           via(request), dev["id"])
    end = alive(dev, data.get("conns"))
    return JSONResponse({"disconnect": end} if end else {})


async def sysinfo(request: Request):
    throttle(request, "device", 600, 60)
    data = await body(request)
    dev = device_check(request, data, create=not outside(request))
    if not dev:
        fail(403, "Neue Geräte bitte zuerst anmelden")
    info = {k: text(data.get(k)) for k in INFO_KEYS}
    db.run("UPDATE devices SET info=?,last_seen=?,ip=? WHERE id=?",
           json.dumps(info, ensure_ascii=False), now(), client_ip(request), dev["id"])
    return PlainTextResponse("SYSINFO_UPDATED")


async def sysinfo_ver(request: Request):
    return PlainTextResponse("1")


async def audit(request: Request):
    throttle(request, "audit", 300, 60)
    data = await body(request)
    dev = device_check(request, data, create=False)
    if not dev or not dev["approved"]:
        fail(403, "Gerät ist nicht freigegeben")
    nonce = text(data.get("nonce"), 64)
    clean = {text(k, 32): (text(v, 1024) or json.dumps(v)[:1024]) for k, v in
             list(data.items())[:24] if k not in ("uuid", "nonce", "id") and v not in ("", None)}
    kind = request.path_params["kind"]
    if kind not in ("conn", "file", "alarm"):
        fail(404, "Not Found")
    if db.log(kind, dev["id"], clean, f"{dev['id']}|{nonce}" if nonce else None) and kind == "conn":
        track(dev, data, client_ip(request))
    return PlainTextResponse("")  # leer = gespeichert


def paged(request: Request, rows: list) -> JSONResponse:
    def num(key, default, top):
        value = request.query_params.get(key, "")
        return min(max(int(value), 1), top) if value.isascii() and value.isdigit() and len(
            value) < 7 else default
    cur, size = num("current", 1, 100000), num("pageSize", 100, 100)
    return JSONResponse({"total": len(rows), "data": rows[(cur - 1) * size:cur * size]})


SEES = ("(?1=1 OR d.owner=?2 OR d.group_id IN "
        "(SELECT group_id FROM group_users WHERE user_id=?2))")


def may_use(user, did: str) -> bool:
    """Eigene Geräte, Geräte der eigenen Gruppen, für Admins alle."""
    return bool(db.one(f"SELECT 1 FROM devices d WHERE d.id=?3 AND d.approved=1 AND {SEES}",  # nosec B608
                       user["is_admin"], user["id"], did))


async def users(request: Request):
    me = auth(request)
    # Dazu die Besitzer der sichtbaren Geräte: danach gruppiert der Client seine Liste
    rows = db.all("SELECT * FROM users WHERE disabled=0 AND (?1=1 OR id=?2 OR id IN (SELECT d.owner "  # nosec B608
                  f"FROM devices d WHERE d.approved=1 AND {SEES})) ORDER BY name",
                  me["is_admin"], me["id"])
    return paged(request, [payload(u) if me["is_admin"] or u["id"] == me["id"] else
                           {**payload(u), "email": "", "is_admin": False} for u in rows])


async def peers(request: Request):
    me = auth(request)
    rows = db.all("SELECT d.*,u.name owner_name,g.name group_name FROM devices d LEFT JOIN users u "  # nosec B608
                  "ON u.id=d.owner LEFT JOIN device_groups g ON g.id=d.group_id "
                  f"WHERE d.approved=1 AND {SEES} ORDER BY d.id", me["is_admin"], me["id"])
    out = []
    for r in rows:
        info = json.loads(r["info"])
        if viewer(info):
            continue
        out.append({"id": r["id"], "status": 1, "user": r["owner_name"] or "",
                    "user_name": r["owner_name"] or "", "note": "",
                    "device_group_name": r["group_name"] or "",
                    "info": {"username": info.get("username", ""), "os": info.get("os", ""),
                             "device_name": info.get("hostname", "")}})
    return paged(request, out)


async def device_groups(request: Request):
    me = auth(request)
    return paged(request, [{"name": g["name"]} for g in db.all(
        "SELECT name FROM device_groups WHERE ?1=1 OR id IN "
        "(SELECT group_id FROM group_users WHERE user_id=?2) ORDER BY name",
        me["is_admin"], me["id"])])


# ---------- Client-API: Adressbuch ----------

READ, WRITE, FULL = 1, 2, 3  # so nennt sie der Client (ShareRule)


def book_of(user) -> str:
    db.run("INSERT OR IGNORE INTO books(guid,user_id) VALUES(?,?)", new_token(), user["id"])
    return db.one("SELECT guid FROM books WHERE user_id=?", user["id"])["guid"]


# Recht eines Benutzers (?1 Admin, ?2 id) am Adressbuch b: das höchste aus Gruppen und Einzelrecht
RULE = ("(CASE WHEN ?1=1 THEN 3 ELSE MAX("
        "COALESCE((SELECT rule FROM book_access WHERE guid=b.guid AND user_id=?2),0),"
        "COALESCE((SELECT MAX(g.rule) FROM book_groups g JOIN group_users u ON u.group_id=g.group_id "
        "WHERE g.guid=b.guid AND u.user_id=?2),0)) END)")


def shared_books(user) -> list:
    return [b for b in db.all(f"SELECT b.*,{RULE} rule FROM books b WHERE b.user_id IS NULL "  # nosec B608
                              "ORDER BY b.name", user["is_admin"], user["id"]) if b["rule"]]


def open_book(request: Request, guid: str, need: int = WRITE) -> str:
    """Eigenes Adressbuch oder ein gemeinsames, wenn das Recht dafür reicht."""
    me = auth(request)
    if same(book_of(me), guid):
        return guid
    row = db.one(f"SELECT {RULE} rule FROM books b WHERE b.guid=?3 AND b.user_id IS NULL",  # nosec B608
                 me["is_admin"], me["id"], guid)
    if not row or row["rule"] < need:
        fail(403, "Kein Zugriff auf dieses Adressbuch")
    return guid


def clean_peer(data: dict) -> dict:
    out: dict = {k: text(data[k], 1024) for k in PEER_TEXT if k in data}
    if isinstance(data.get("tags"), list):
        out["tags"] = [text(t, 64) for t in data["tags"][:50] if isinstance(t, str)]
    if isinstance(data.get("same_server"), bool):
        out["same_server"] = data["same_server"]
    return out


def save_peer(guid: str, pid: str, data: dict) -> None:
    db.run("INSERT INTO ab_peers VALUES(?,?,?) ON CONFLICT(guid,peer) DO UPDATE SET "
           "blob=excluded.blob", guid, pid, box.seal(data))


def ab_rows(guid: str) -> list[dict]:
    return [{**box.open(r["blob"]), "id": r["peer"]} for r in
            db.all("SELECT * FROM ab_peers WHERE guid=? ORDER BY peer", guid)]


async def ab_settings(request: Request):
    auth(request)
    return JSONResponse({"max_peer_one_ab": MAX_PEERS})


async def ab_personal(request: Request):
    return JSONResponse({"guid": book_of(auth(request))})


async def ab_shared(request: Request):
    me = auth(request)
    return paged(request, [{"guid": b["guid"], "name": b["name"], "owner": "", "note": b["note"],
                            "rule": b["rule"], "info": {}} for b in shared_books(me)])


async def ab_peers(request: Request):
    return paged(request, ab_rows(open_book(request, request.query_params.get("ab", ""), READ)))


async def ab_tags(request: Request):
    guid = open_book(request, request.path_params["guid"], READ)
    return JSONResponse([{"name": r["name"], "color": r["color"]} for r in
                         db.all("SELECT * FROM ab_tags WHERE guid=? ORDER BY name", guid)])


async def ab_peer_add(request: Request):
    guid = open_book(request, request.path_params["guid"])
    data = await body(request)
    pid = text(data.get("id"), 128)
    if not pid:
        fail(400, "id fehlt")
    if db.one("SELECT COUNT(*) c FROM ab_peers WHERE guid=?", guid)["c"] >= MAX_PEERS:
        fail(400, "Adressbuch ist voll")
    save_peer(guid, pid, clean_peer(data))
    return PlainTextResponse("")


async def ab_peer_update(request: Request):
    guid = open_book(request, request.path_params["guid"])
    data = await body(request)
    pid = text(data.get("id"), 128)
    row = db.one("SELECT blob FROM ab_peers WHERE guid=? AND peer=?", guid, pid)
    if not row:
        fail(404, "Eintrag nicht gefunden")
    save_peer(guid, pid, {**box.open(row["blob"]), **clean_peer(data)})
    return PlainTextResponse("")


async def ab_peer_delete(request: Request):
    guid = open_book(request, request.path_params["guid"])
    for pid in (await body(request, list))[:MAX_PEERS]:
        db.run("DELETE FROM ab_peers WHERE guid=? AND peer=?", guid, text(pid, 128))
    return PlainTextResponse("")


def tag_color(data: dict) -> int:
    color = data.get("color")
    if type(color) is not int or not 0 <= color <= 0xFFFFFFFF:
        fail(400, "Ungültige Farbe")
    return color


async def ab_tag_add(request: Request):
    guid = open_book(request, request.path_params["guid"])
    data = await body(request)
    name = text(data.get("name"), 64)
    if not name or db.one("SELECT COUNT(*) c FROM ab_tags WHERE guid=?", guid)["c"] >= MAX_TAGS:
        fail(400, "Tag ungültig oder zu viele Tags")
    db.run("INSERT OR REPLACE INTO ab_tags VALUES(?,?,?)", guid, name, tag_color(data))
    return PlainTextResponse("")


async def ab_tag_update(request: Request):
    guid = open_book(request, request.path_params["guid"])
    data = await body(request)
    db.run("UPDATE ab_tags SET color=? WHERE guid=? AND name=?", tag_color(data), guid,
           text(data.get("name"), 64))
    return PlainTextResponse("")


def retag(guid: str, change) -> None:
    for peer in ab_rows(guid):
        tags = change(peer.get("tags", []))
        if tags != peer.get("tags", []):
            pid = peer.pop("id")
            save_peer(guid, pid, {**peer, "tags": tags})


async def ab_tag_rename(request: Request):
    guid = open_book(request, request.path_params["guid"])
    data = await body(request)
    old, new = text(data.get("old"), 64), text(data.get("new"), 64)
    if not new or db.one("SELECT 1 FROM ab_tags WHERE guid=? AND name=?", guid, new):
        fail(400, "Tag existiert bereits oder ist leer")
    db.run("UPDATE ab_tags SET name=? WHERE guid=? AND name=?", new, guid, old)
    retag(guid, lambda tags: [new if t == old else t for t in tags])
    return PlainTextResponse("")


async def ab_tag_delete(request: Request):
    guid = open_book(request, request.path_params["guid"])
    names = {text(t, 64) for t in (await body(request, list))[:MAX_TAGS]}
    for name in names:
        db.run("DELETE FROM ab_tags WHERE guid=? AND name=?", guid, name)
    retag(guid, lambda tags: [t for t in tags if t not in names])
    return PlainTextResponse("")


# ---------- Admin-Oberfläche ----------

def check_origin(request: Request) -> None:
    origin = request.headers.get("origin", "")
    if origin not in cfg.origins or urlsplit(origin).hostname != via(request):
        fail(403, "Ungültige Herkunft")


def account(request: Request):
    """Wer im Browser angemeldet ist, auch ohne Admin-Rechte."""
    return db.one("SELECT u.*, s.csrf, s.hash FROM sessions s JOIN users u ON u.id=s.user_id "
                  "WHERE s.hash=? AND s.expires>? AND u.disabled=0",
                  digest(request.cookies.get(COOKIE, "")), now())


def session(request: Request):
    me = account(request)
    if not me or not me["is_admin"] or outside(request) and not (admin_outside and me["totp"]):
        return None
    return me


def open_session(request: Request, user):
    token = new_token()
    db.run("INSERT INTO sessions VALUES(?,?,?,?)", digest(token), user["id"], new_token(),
           now() + SESSION_SECONDS)
    home = "/konto"
    if user["is_admin"] and (not outside(request) or admin_outside and user["totp"]):
        home = "/admin"
        if outside(request):
            notify.event("outside", f"{user['name']} hat sich aus dem Internet an der Verwaltung "
                                    f"angemeldet (IP {client_ip(request)}).",
                         f"{user['id']}|{client_ip(request)}", 3600)
    db.log("admin_login", "", {"user": user["name"], "ip": client_ip(request)})
    resp = RedirectResponse(home, 303)
    set_cookie(resp, COOKIE, token, SESSION_SECONDS)
    return resp


def client_config() -> dict:
    """Konfiguration, die RustDesk aus der Zwischenablage oder als QR-Code einliest."""
    row = db.one("SELECT value FROM meta WHERE name='rustdesk_key'")
    if not row:
        return {}
    key = box.open(row["value"])["key"]
    data = json.dumps({"host": cfg.host, "relay": cfg.host, "api": cfg.public_url, "key": key},
                      separators=(",", ":"))
    code = base64.urlsafe_b64encode(data.encode()).decode()[::-1]
    qr = segno.make("config=" + data, error="m", micro=False)
    return {"code": code, "key": key,
            "qr": Markup(qr.svg_inline(scale=4, dark="#000", light="#fff", border=3))}  # nosec B704


def parse_proxies(value: str) -> list:
    out = []
    for item in re.split(r"[\s,;]+", value.strip()):
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            fail(400, f"Keine gültige IP oder kein gültiges Netz: {item[:64]}")
        if not any(net.version == n.version and net.subnet_of(n) for n in NETS):
            fail(400, f"Nur interne Adressen sind erlaubt: {net}")
        if net.prefixlen < (16 if net.version == 4 else 64):
            fail(400, f"Das Netz {net} ist zu gross. Trage nur die Proxys ein, nicht dein ganzes LAN")
        out.append(net)
    if len(out) > 20:
        fail(400, "Höchstens 20 Einträge")
    return out


def load_proxies() -> list:
    row = db.one("SELECT value FROM meta WHERE name='proxies'")
    return [ipaddress.ip_network(n) for n in box.open(row["value"])["nets"]] if row else []


def own_addresses() -> list[str]:
    """IPv4-Adressen des Containers in allen seinen Netzen."""
    out = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            with contextlib.suppress(OSError):
                raw = fcntl.ioctl(sock, 0x8915, struct.pack("256s", name.encode()[:15]))  # SIOCGIFADDR
                out.append(socket.inet_ntoa(raw[20:24]))
    return sorted(set(out) - {"127.0.0.1"})


async def proxy_save(request: Request):
    global proxies, internet, account_outside, admin_outside
    me, form = await admin_post(request, 5)
    nets = parse_proxies(str(form.get("proxies", ""))[:2000])
    db.run("INSERT OR REPLACE INTO meta VALUES('proxies',?)",
           box.seal({"nets": [str(n) for n in nets]}))
    proxies = nets
    notify.recheck = True
    cfg.proxied = bool(nets)
    if not nets:  # ohne Proxy gibt es keinen Zugriff von aussen
        internet = account_outside = admin_outside = False
        db.run("DELETE FROM meta WHERE name IN ('internet','account_outside','admin_outside')")
    db.log("admin", "", {"user": me["name"], "act": "proxies",
                         "target": ", ".join(map(str, nets))})
    return RedirectResponse("/admin/zugriff#proxy", 303)


def single_proxies() -> list[str]:
    return [str(n.network_address) for n in proxies if n.num_addresses == 1]


async def proxy_check(request: Request):
    await admin_post(request, 5)
    throttle(request, "proxycheck", 10, 60)
    notify.recheck = True
    ips = single_proxies()
    if not ips:
        fail(400, "Trage zuerst die einzelne IP-Adresse deines Proxys ein (kein Netz)")
    results = await check_domain(cfg.host)
    return page("proxycheck.html", results=results, ok=all(r[0] for r in results),
                url=cfg.public_url, host=cfg.host, back="proxy")


async def check_domain(host: str) -> list[tuple[bool, str]]:
    """DNS, Zertifikat, Proxy und WebSocket für eine Domain, so wie ein Client sie erlebt."""
    ips = single_proxies()
    if ips:
        port = urlsplit(cfg.public_url).port or 443
        results = [await proxycheck.dns(host, ips)]
        for ip in ips[:3]:
            results += await proxycheck.check(
                host, ip, port, lambda peer: any(address(peer) in n for n in proxies),
                HSTS_MAX)
        return results
    results = [await proxycheck.dns(host, [cfg.bind_ip])] if cfg.bind_ip else []
    good = tls.covers(host) or not tls.leaf and host == cfg.env_host
    results.append((good, f"Das Zertifikat gilt für {host}" if good else
                    f"Das Zertifikat gilt nicht für {host}. Lade eines hoch, das alle Domains enthält"))
    return results


def load_domains() -> None:
    cfg.host, cfg.more = cfg.env_host, []
    raw = db.setting("domains")
    if not raw:
        return
    saved = box.open(raw)
    names = [saved["main"], *saved["more"]]
    if saved["env"] != cfg.env_host:  # API_HOST in .env geändert: das gilt, sonst sperrt man sich aus
        names = [cfg.env_host, *(n for n in names if n != cfg.env_host)]
    cfg.host, cfg.more = names[0], names[1:]


def save_domains(names: list[str]) -> None:
    db.set("domains", box.seal({"main": names[0], "more": names[1:], "env": cfg.env_host}))
    load_domains()
    tls.host = cfg.host
    tls.load()
    notify.recheck = True


async def root(request: Request):
    return RedirectResponse("/konto", 303)


async def proxy_arrived(request: Request):
    if not proxycheck.arrived(request.path_params["number"], request.scope["peer"],
                              client_ip(request)):
        fail(404, "Not Found")
    return PlainTextResponse("ok")


async def key_save(request: Request):
    me, form = await admin_post(request, 5)
    key = str(form.get("key", "")).strip()
    try:
        valid = len(base64.b64decode(key, validate=True)) == 32
    except ValueError:
        valid = False
    if not valid:
        fail(400, "Das ist kein öffentlicher RustDesk-Schlüssel (Inhalt von id_ed25519.pub)")
    db.run("INSERT OR REPLACE INTO meta VALUES('rustdesk_key',?)", box.seal({"key": key}))
    db.log("admin", "", {"user": me["name"], "act": "rustdesk_key", "target": ""})
    return RedirectResponse("/admin/client", 303)


def download(data: bytes, name: str, kind: str) -> Response:
    return Response(data, media_type=kind,
                    headers={"content-disposition": f'attachment; filename="{name}"'})


async def log_download(request: Request):
    me, form = await admin_post(request, 5)
    out = io.StringIO()
    sheet = csv.writer(out, delimiter=";", lineterminator="\r\n")
    sheet.writerow([tr(x) for x in ("Zeit", "Art", "Gerät", "Details", "Rohdaten")])
    where, args = extra.log_filter(form)
    for row in db.all(f"SELECT * FROM audit WHERE {where} ORDER BY n DESC", *args):  # nosec B608
        cells = [local_time(row["ts"], "%d.%m.%Y %H:%M:%S"),
                 tr(KINDS.get(row["kind"], row["kind"])),
                 row["device"], describe(row["data"]), row["data"]]
        # Führendes = + - @ würde Excel als Formel ausführen
        sheet.writerow(["'" + c if c[:1] in "=+-@\t\r" and c else c for c in cells])
    db.log("admin", "", {"user": me["name"], "act": "log", "target": ""})
    return download(("\ufeff" + out.getvalue()).encode(),
                    f"control-panel-protokoll-{local_time(now(), '%Y-%m-%d')}.csv",
                    "text/csv; charset=utf-8")


async def backup_download(request: Request):
    me, form = await admin_post(request, 5)
    throttle(request, "backup", 5, 300)
    password = str(form.get("password", ""))
    if not 12 <= len(password) <= 1024:
        fail(400, "Das Backup-Passwort braucht mindestens 12 Zeichen")
    if password != str(form.get("repeat", "")):
        fail(400, "Die beiden Passwörter stimmen nicht überein")
    db.log("admin", "", {"user": me["name"], "act": "backup", "target": ""})
    try:
        data = backup.create(db.con, password)
    except backup.BackupError as exc:
        fail(500, str(exc))
    return download(data, f"control-panel-{local_time(now(), '%Y-%m-%d-%H%M%S')}.rcpbackup",
                    "application/octet-stream")


async def job_start(request: Request):
    me, _ = await admin_post(request, 5)
    job = request.path_params["job"]
    if job not in ("update", "backup", "check", "rustdesk", "system", "all"):
        fail(404, "Diese Seite gibt es nicht")
    state = hostjobs.status(job)
    if not state["ready"]:
        fail(400, "Der Dienst ist auf dem Server nicht installiert (install-service.sh)")
    if not any(hostjobs.status(j)["busy"] for j in ({job} if job == "backup" else hostjobs.JOBS)):
        if not hostjobs.request(job):
            fail(500, "Der Auftrag konnte nicht abgelegt werden. Rechte von control/in prüfen")
        db.log("admin", "", {"user": me["name"], "act": job, "target": ""})
    return RedirectResponse("/admin/backup", 303)


async def admin_login(request: Request):
    check_origin(request)
    form = await read_form(request, fields=5)
    try:
        user = await verify_local(request, str(form.get("name", ""))[:64],
                                  str(form.get("password", "")))
        if user["totp"]:
            if not form.get("code"):
                fail(401, "Dieses Konto verlangt zusätzlich den 2FA-Code")
            check_totp(request, user, str(form.get("code")))
    except HTTPException as exc:
        return page("login.html", exc.status_code, error=tr(exc.detail), path=request.url.path)
    return open_session(request, user)


async def admin_oidc(request: Request):
    if not cfg.oidc:
        fail(404, "OIDC ist nicht eingerichtet")
    throttle(request, "oidc", 20, 300)
    flow = oidc.add(Flow("admin", client_ip(request)))
    return RedirectResponse(f"{cfg.public_url}/oidc/start?f={flow.start}", 303)


async def admin_post(request: Request, fields: int, files: int = 0, who=session):
    check_origin(request)
    me = who(request)
    if not me:
        fail(403, "Sitzung ungültig")
    form = await read_form(request, fields, files)
    if not same(me["csrf"], str(form.get("csrf", ""))):
        fail(403, "Sitzung ungültig")
    return me, form


def drop_totp(user_id) -> None:
    db.run("UPDATE users SET totp=NULL WHERE id=?", user_id)
    db.run("DELETE FROM recovery WHERE user_id=?", user_id)


def recovery_codes(user_id) -> list[str]:
    codes = totp.new_recovery()
    db.run("DELETE FROM recovery WHERE user_id=?", user_id)
    for code in codes:
        db.run("INSERT INTO recovery VALUES(?,?)", user_id, digest(totp.plain(code)))
    return codes


def totp_steps(me, user, form, base: str):
    """Zeigt den QR-Code, prüft den ersten Code und gibt dann die Wiederherstellungscodes aus."""
    error = ""
    if form.get("act") == "confirm" and user["id"] in setups:
        secret = setups[user["id"]]
        step = totp.verify(secret, str(form.get("code", ""))[:12], 0)
        if step is not None:
            del setups[user["id"]]
            db.run("UPDATE users SET totp=?,totp_step=? WHERE id=?", box.seal({"secret": secret}),
                   step, user["id"])
            sign_out(user["id"], me["hash"])
            db.log("admin", "", {"user": me["name"], "act": "2fa_on", "target": user["name"]})
            return page("codes.html", me=me, u=user, codes=recovery_codes(user["id"]), base=base)
        error = tr("Der Code stimmt nicht. Prüfe die Uhrzeit auf Handy und Server.")
    else:
        setups[user["id"]] = totp.new_secret()
    secret = setups[user["id"]]
    qr = segno.make(totp.uri(secret, user["name"]), error="m", micro=False)
    return page("totp.html", me=me, u=user, secret=secret, error=error, base=base,
                qr=Markup(qr.svg_inline(scale=5, dark="#000", light="#fff", border=3)))  # nosec B704


async def totp_setup(request: Request):
    me, form = await admin_post(request, 5)
    user = user_by_id(request)
    if user["pw"] is None:
        fail(400, f"Dieses Konto wird in {cfg.oidc_name} verwaltet")
    base = f"/admin/user/{user['id']}"
    if form.get("act") == "off":
        drop_totp(user["id"])
        db.log("admin", "", {"user": me["name"], "act": "2fa_off", "target": user["name"]})
        return RedirectResponse(base, 303)
    return totp_steps(me, user, form, base)


async def internet_save(request: Request):
    global internet, account_outside, admin_outside
    me, form = await admin_post(request, 5)
    if "1" in (form.get("on"), form.get("account"), form.get("admin")) and not proxies:
        fail(400, "Trage zuerst deinen Reverse Proxy ein, sonst sind Clients nicht unterscheidbar")
    if form.get("account") in ("0", "1"):
        account_outside = form.get("account") == "1"
        db.set("account_outside", b"1" if account_outside else None)
        if not account_outside:  # die Verwaltung braucht die Konto-Seite
            admin_outside = False
            db.set("admin_outside", None)
        db.log("admin", "", {"user": me["name"], "act": "internet",
                             "target": "Konto-Seite " + ("ein" if account_outside else "aus")})
        return RedirectResponse("/admin/zugriff#internet", 303)
    if form.get("admin") in ("0", "1"):
        if form.get("admin") == "1" and not me["totp"]:
            fail(400, "Richte zuerst 2FA für dein eigenes Konto ein, sonst kommst du von aussen "
                      "nicht hinein")
        admin_outside = form.get("admin") == "1"
        db.set("admin_outside", b"1" if admin_outside else None)
        if admin_outside:
            account_outside = True
            db.set("account_outside", b"1")
        db.log("admin", "", {"user": me["name"], "act": "internet",
                             "target": "Admin-Seite " + ("ein" if admin_outside else "aus")})
        return RedirectResponse("/admin/zugriff#internet", 303)
    on = form.get("on") == "1"
    if on:
        db.run("INSERT OR REPLACE INTO meta VALUES('internet',x'01')")
    else:
        db.run("DELETE FROM meta WHERE name='internet'")
    internet = on
    db.log("admin", "", {"user": me["name"], "act": "internet", "target": "App-Verbindung " + ("ein" if on else "aus")})
    return RedirectResponse("/admin/zugriff#internet", 303)


def sign_out(user_id, keep: str = "") -> None:
    db.run("DELETE FROM tokens WHERE user_id=?", user_id)
    db.run("DELETE FROM sessions WHERE user_id=? AND hash<>?", user_id, keep)


def cut_session(row) -> None:
    cut.setdefault(row["device"], set()).add(row["conn"])
    for n in [n for n, since in cutting.items() if now() - since > 60]:
        del cutting[n]
    cutting[row["n"]] = now()


def cut_sessions(user_id) -> None:
    """Trennt laufende Sitzungen, die von Geräten dieses Benutzers ausgehen."""
    for row in db.all("SELECT n,device,conn FROM conns WHERE ended IS NULL AND peer IN (SELECT id FROM "
                      "devices WHERE owner=?1 UNION SELECT device FROM tokens WHERE user_id=?1)",
                      user_id):
        cut_session(row)


def user_by_id(request: Request):
    user = db.one("SELECT * FROM users WHERE id=?", request.path_params["id"])
    if not user:
        fail(404, "Benutzer nicht gefunden")
    return user


async def user_page(request: Request):
    me = session(request)
    if not me:
        return RedirectResponse("/admin", 303)
    user = user_by_id(request)
    count = db.one("SELECT (SELECT COUNT(*) FROM ab_peers p JOIN books b ON b.guid=p.guid WHERE "
                   "b.user_id=?1) ab, (SELECT COUNT(*) FROM devices WHERE owner=?1) dev", user["id"])
    return page("user.html", me=me, u=user, count=count, **extra.access_of(user))


async def user_save(request: Request):
    me, form = await admin_post(request, 10)
    user = user_by_id(request)
    if user["pw"] is None:
        fail(400, f"Dieses Konto wird in {cfg.oidc_name} verwaltet")
    name, pw = str(form.get("name", "")).strip()[:64], str(form.get("password", ""))
    is_admin = int(form.get("role") == "admin")
    if not DEVICE_ID.fullmatch(name) or pw and not 12 <= len(pw) <= 1024:
        fail(400, "Name ungültig oder Passwort kürzer als 12 Zeichen")
    if pw and weak_password(pw, name, cfg.host):
        fail(400, "Dieses Passwort ist zu leicht zu erraten. Wähle ein anderes")
    if user["id"] == me["id"] and not is_admin:
        fail(400, "Du kannst dir die Admin-Rechte nicht selbst entziehen")
    hashed = await asyncio.to_thread(hash_password, pw) if pw else user["pw"]
    try:
        db.run("UPDATE users SET name=?,display=?,email=?,is_admin=?,pw=? WHERE id=?", name,
               text(form.get("display"), 128), text(form.get("email"), 254), is_admin, hashed,
               user["id"])
    except sqlite3.IntegrityError:
        fail(400, "Name ist schon vergeben")
    if pw or is_admin != user["is_admin"]:
        sign_out(user["id"], me["hash"])
    db.log("admin", "", {"user": me["name"], "act": "edituser", "target": name,
                         "password": bool(pw), "admin": bool(is_admin)})
    return RedirectResponse("/admin/benutzer", 303)


async def user_delete(request: Request):
    me, _ = await admin_post(request, 5)
    user = user_by_id(request)
    if user["id"] == me["id"]:
        fail(400, "Du kannst dein eigenes Konto nicht löschen")
    cut_sessions(user["id"])
    db.run("DELETE FROM users WHERE id=?", user["id"])  # Adressbuch und Tokens folgen automatisch
    db.log("admin", "", {"user": me["name"], "act": "deluser", "target": user["name"]})
    return RedirectResponse("/admin/benutzer", 303)


async def cert_upload(request: Request):
    me, form = await admin_post(request, 5, files=5)
    files = [await f.read() for f in form.getlist("files") if not isinstance(f, str)]
    try:
        await asyncio.to_thread(tls.store, files, form.get("force") == "1")
    except CertError as exc:
        fail(400, str(exc))
    db.log("admin", "", {"user": me["name"], "act": "cert_upload", "target": tls.info["until"]})
    return RedirectResponse("/admin/zugriff#zertifikat", 303)


async def cert_remove(request: Request):
    me, _ = await admin_post(request, 5)
    tls.remove()
    db.log("admin", "", {"user": me["name"], "act": "cert_remove", "target": ""})
    return RedirectResponse("/admin/zugriff#zertifikat", 303)


def remove_device(did: str) -> None:
    db.run("DELETE FROM devices WHERE id=?", did)
    db.run("DELETE FROM gateway WHERE id=?", did)
    db.run("UPDATE conns SET ended=? WHERE device=? AND ended IS NULL", now(), did)


async def admin_action(request: Request):
    me, form = await admin_post(request, 10)
    act, target = str(form.get("act", "")), str(form.get("target", ""))
    if act == "logout":
        db.run("DELETE FROM sessions WHERE hash=?", me["hash"])
    elif act == "approve":
        db.run("UPDATE devices SET approved=1 WHERE id=?", target)
    elif act == "remove":
        remove_device(target)
    elif act == "revoke":
        cut_sessions(target)
        sign_out(target, me["hash"])
    elif act == "toggle" and target != str(me["id"]):
        db.run("UPDATE users SET disabled=1-disabled WHERE id=?", target)
        cut_sessions(target)
        sign_out(target)
    elif act == "adduser":
        name, pw = str(form.get("name", "")).strip()[:64], str(form.get("password", ""))
        if not DEVICE_ID.fullmatch(name) or not 12 <= len(pw) <= 1024:
            fail(400, "Name ungültig oder Passwort kürzer als 12 Zeichen")
        if weak_password(pw, name, cfg.host):
            fail(400, "Dieses Passwort ist zu leicht zu erraten. Wähle ein anderes")
        try:
            db.run("INSERT INTO users(name,pw,created) VALUES(?,?,?)", name,
                   await asyncio.to_thread(hash_password, pw), now())
        except sqlite3.IntegrityError:
            fail(400, "Name ist schon vergeben")
        target = name
    else:
        fail(400, "Unbekannte Aktion")
    if act != "logout":
        db.log("admin", "", {"user": me["name"], "act": act, "target": target[:64]})
    if act == "logout":
        return RedirectResponse("/konto" if outside(request) else "/admin", 303)
    if act == "revoke":
        return RedirectResponse("/admin/benutzer?abgemeldet=1", 303)
    return RedirectResponse("/admin/benutzer" if act in ("toggle", "adduser")
                            else "/admin", 303)


# ---------- RustDesk über WebSocket (wss) ----------

ws_open: dict[str, int] = {}
ws_waiting: set[object] = set()


def ws_device_allowed(did: str, uuid: str, pk: bytes, ip: str) -> bool:
    """Schützt Geräte-IDs. hbbs sieht hier nur unsere Adresse und kann das nicht mehr selbst."""
    if not DEVICE_ID.fullmatch(did):
        return False
    known = db.one("SELECT uuid FROM devices WHERE id=?", did)
    old = db.one("SELECT * FROM gateway WHERE id=?", did)
    key = digest(pk.hex())
    if (known and not same(known["uuid"], digest(uuid))
            or old and (not same(old["uuid"], digest(uuid))
                        or old["pk"] != key and old["ip"] != ip)):
        if limiter.allow("wsid|" + did, 1, 3600):
            db.log("id_conflict", did, {"ip": ip})
            notify.event("conflict", f"Ein anderes Gerät gibt sich als {did} aus (IP {ip}).", did,
                         86400)
        return False
    db.run("INSERT OR REPLACE INTO gateway VALUES(?,?,?,?,?)", did, digest(uuid), key, ip, now())
    return True


class Policy:
    """Was eine WebSocket-Verbindung bei hbbs und hbbr darf.

    Intern wie beim freien RustDesk-Server. Von aussen nur mit Nachweis: Verbinden verlangt ein
    gültiges Login-Token, Geräte müssen bekannt sein, Antworten und Relay-Sitzungen müssen zu
    einem Vorgang gehören, der vorher hier durchging.
    """

    def __init__(self, ip: str, external: bool) -> None:
        self.ip, self.external = ipkey(ip), external
        self.real_ip = ip

    def accepted(self) -> None:
        """Die erste Nachricht ist geprüft, die Verbindung zählt nicht mehr als wartend."""
        ws_waiting.discard(self)

    def owns(self, did: str, uuid: str, pk: bytes) -> bool:
        return ws_device_allowed(did, uuid, pk, self.real_ip)

    def registering(self, did: str, uuid: str) -> None:
        dev = db.one("SELECT d.* FROM devices d LEFT JOIN users u ON u.id=d.owner WHERE d.id=? AND "
                     "(d.approved=1 OR u.disabled=0)", did)
        if self.external and not (dev and same(dev["uuid"], digest(uuid))):
            raise gateway.Refused("Gerät ist von aussen noch nicht angemeldet")
        if dev:
            recent.add("ip", self.ip, 3600)

    def delivered(self, kind: int, value: dict) -> None:
        recent.add("addr", value.get({gateway.REQUEST_RELAY: 3, gateway.ICE: 2}.get(kind, 1)), 120)
        if kind == gateway.REQUEST_RELAY:
            recent.add("uuid", value.get(2), 120)

    @staticmethod
    def refusal(kind: int, why: str) -> bytes:
        """Antwort, die der Client als Fehlermeldung anzeigt."""
        raw = tr(why, cfg.language).encode()
        return gateway.blob(19, gateway.blob(6, raw)) if kind == gateway.REQUEST_RELAY else (
            gateway.blob(11, gateway.blob(7, raw)))

    def outgoing(self, data: bytes) -> bytes:
        kind, raw = gateway.kind_of(data)
        # Nur die Online-Abfrage enthält ein Feld mehrmals (die Liste der Geräte)
        value = gateway.fields(raw, single=kind != gateway.ONLINE_REQ)
        field = {8: 5, gateway.REQUEST_RELAY: 8, 26: 1}.get(kind)  # wo das Token steht
        connecting = kind in (8, gateway.REQUEST_RELAY)
        token = value.get(field) if field else None
        # Wer ein Token schickt, muss ein gültiges haben: Abgemeldete kommen auch intern nicht weiter
        if self.external and field or connecting and (strict or token):
            user = isinstance(token, bytes) and db.one(
                "SELECT u.id,u.is_admin FROM tokens t JOIN users u ON u.id=t.user_id WHERE "
                "t.hash=? AND t.expires>? AND u.disabled=0",
                digest(token.decode("utf-8", "replace")), now())
            if not user:
                raise gateway.Refused("Verbindung ohne Anmeldung", self.refusal(
                    kind, "Du bist abgemeldet. Starte RustDesk neu und melde dich wieder an"
                    if token else "Bitte in RustDesk anmelden"))
            target = value.get(1)
            did = target.decode("utf-8", "replace") if isinstance(target, bytes) else ""
            if strict and connecting and not may_use(user, did):
                raise gateway.Refused(f"Kein Recht für Gerät {did[:64]}", self.refusal(
                    kind, "Du hast kein Recht, dieses Gerät zu steuern"))
            recent.add("ip", self.ip, 3600)
        elif self.external and kind in (10, 13, 19, gateway.ICE):  # Antworten eines Geräts
            if not recent.has("addr", value.get(2 if kind == gateway.ICE else 1)):
                raise gateway.Refused("Antwort ohne passende Anfrage")
        elif self.external and not (kind in (20, gateway.ONLINE_REQ)
                                    and recent.has("ip", self.ip)):
            raise gateway.Refused("Von aussen nicht erlaubt")
        if kind in (gateway.REQUEST_RELAY, 19):
            recent.add("uuid", value.get(2), 120)
        return gateway.without(data, field) if field else data  # hbbs braucht das Token nicht

    def incoming(self, data: bytes) -> None:
        with contextlib.suppress(gateway.Bad):
            kind, raw = gateway.kind_of(data)
            if kind in (gateway.REQUEST_RELAY, 19):
                recent.add("uuid", gateway.fields(raw).get(2), 120)

    def relay(self, data: bytes) -> None:
        if self.external:
            kind, raw = gateway.kind_of(data)
            if kind != gateway.REQUEST_RELAY or not recent.has("uuid",
                                                               gateway.fields(raw, single=True).get(2)):
                raise gateway.Refused("Unbekannte Relay-Sitzung")


async def ws_proxy(ws: WebSocket):
    """/ws/id geht über den Übersetzer zu hbbs, /ws/relay unverändert zu hbbr."""
    kind = ws.path_params["kind"]
    target, ip = cfg.ws.get(kind), client_ip(ws)
    if not target or ws.headers.get("origin", cfg.public_url) not in cfg.origins:
        return await ws.close(1008)
    policy, slot = Policy(ip, outside(ws)), ipkey(ip)
    if ws_open.get(slot, 0) >= WS_PER_IP or policy.external and len(ws_waiting) >= WS_WAITING:
        return await ws.close(1013)
    ws_open[slot] = ws_open.get(slot, 0) + 1
    if policy.external:
        ws_waiting.add(policy)
    try:
        if kind == "id":
            await gateway.rendezvous(ws, gateway.Hbbs(target), ip, policy)
        else:
            await gateway.forward(ws, target, kind, ip, WS_MAX, None, policy)
    except gateway.Refused as exc:
        if exc.reply:
            with contextlib.suppress(RuntimeError, WebSocketDisconnect):
                await ws.send_bytes(exc.reply)
        if limiter.allow("wsref|" + ipkey(ip), 1, 600):
            db.log("ws_refused", "", {"ip": ip, "reason": str(exc)})
    except (OSError, EOFError, TimeoutError, UnicodeDecodeError, gateway.Bad, WebSocketDisconnect,
            websockets.WebSocketException) as exc:
        ended = isinstance(exc, (websockets.ConnectionClosed, WebSocketDisconnect))
        if not ended and limiter.allow("wslog|" + kind, 5, 60):
            log.warning("RustDesk (%s) unter %s: %s %s", kind, target, type(exc).__name__,
                        exc if isinstance(exc, gateway.Bad) else "")
    finally:
        policy.accepted()
        ws_open[slot] -= 1
        if not ws_open[slot]:
            del ws_open[slot]
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await ws.close(1001)


# ---------- App ----------

HEADERS = {
    b"content-security-policy": b"default-src 'none'; style-src 'self'; img-src 'self'; "
                                b"script-src 'self'; connect-src 'self'; "  # nur static/reload.js
                                b"form-action 'self'; "
                                b"base-uri 'none'; frame-ancestors 'none'",
    b"x-content-type-options": b"nosniff",
    b"referrer-policy": b"same-origin",
    b"cache-control": b"no-store",
}
HSTS = b"strict-transport-security"
HSTS_MAX = 7 * 86400


def hsts(peer, headers: list) -> bytes:
    """Wie lange der Browser auf gültigem TLS besteht. Solange lässt er keine Ausnahme zu, auch nicht für
    die interne CA. Darum endet die Frist einen Tag vor dem Zertifikat, das der Browser sieht, und ist
    0 (löscht die gespeicherte Frist), wenn es unbekannt oder nicht öffentlich vertrauenswürdig ist."""
    host = dict(headers).get(b"host", b"").decode("latin-1").lower().rsplit(":", 1)[0]
    until = 0
    if any(peer in net for net in proxies):
        sent = [v for k, v in headers if k == b"x-forwarded-for"]
        last = address(sent[-1].decode("latin-1").split(",")[-1]) if sent else None
        # Steht noch ein Proxy davor, sieht der Browser dessen Zertifikat, und das kennen wir nicht.
        if not any(last in net for net in proxies if last):
            end, good = notify.proxy_certs.get((str(peer), host), (0, False))
            until = end if good else 0
    elif tls.info.get("trusted") and tls.covers(host):
        until = int(tls.leaf.not_valid_after_utc.timestamp())
    # Nur für diese Domain, nicht für Unterdomains: dort laufen evtl. Dienste noch ohne TLS.
    return b"max-age=%d" % min(max(until - 86400 - now(), 0), HSTS_MAX)


def internal(ip) -> bool:
    return any(ip in net for net in NETS)


def address(value: str):
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def real_client(peer, headers: list):
    """Echte Client-Adresse. Weiterleitungs-Header zählen nur von eingetragenen Proxys."""
    if not any(peer in net for net in proxies):
        return peer
    found = {b"x-forwarded-for": [], b"x-real-ip": []}
    for name, value in headers:
        if name in found:
            found[name] += value.decode("latin-1").split(",")
    # Jeder Proxy hängt hinten an: Es gilt die letzte Adresse, die kein eigener Proxy ist.
    ip = peer
    for value in reversed(found[b"x-forwarded-for"] or found[b"x-real-ip"][-1:]):
        ip = address(value)
        if ip is None:
            return None  # unlesbar: lieber ablehnen als dem Proxy selbst zurechnen
        if not any(ip in net for net in proxies):
            break
    return ip


OUTSIDE = ("/api/", "/oidc/", "/ws/")  # was RustDesk-Clients brauchen


def open_outside(path: str) -> bool:
    """Welche Seiten gibt es aus dem Internet? Jeder Schalter gilt nur für seinen Teil."""
    if path.startswith("/static/"):
        return internet or account_outside  # Aussehen der Seiten, enthält keine Daten
    if path.startswith("/admin"):
        return admin_outside and not path.startswith("/admin/oidc")  # dort gibt es kein 2FA von uns
    return internet and path.startswith(OUTSIDE) or account_outside and (
        path == "/" or path.startswith(("/konto", "/sprache/")))


def silent_proxy(peer, headers: list) -> bool:
    """Ein eingetragener Proxy, der nicht sagt, für wen er fragt. Internet und LAN wären nicht zu trennen."""
    return any(peer in net for net in proxies) and not any(
        name in (b"x-forwarded-for", b"x-real-ip") for name, _ in headers)


class Gate:
    """Lässt nur erlaubte Netze und den richtigen Hostnamen durch, begrenzt die Rate, setzt Header."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        host = dict(scope["headers"]).get(b"host", b"").decode("latin-1").lower()
        peer = address((scope.get("client") or ("",))[0])
        ip = real_client(peer, scope["headers"]) if peer else None
        status, why = 0, ""
        external = ip is not None and not internal(ip)
        path = scope["path"]
        if ip is None:
            status = 403
        elif silent_proxy(peer, scope["headers"]) and not path.startswith("/proxycheck/"):
            status, why = 403, "Der Reverse Proxy schickt die Client-Adresse nicht mit (X-Forwarded-For)"
        elif not internal(peer) or external and not open_outside(path):
            status = 404  # nach aussen sieht Gesperrtes aus, als gäbe es das nicht
        elif host.rsplit(":", 1)[0] not in cfg.hosts and not (
                path == "/healthz" and peer.is_loopback):
            status = 421
        elif not limiter.allow(f"all|{ipkey(str(ip))}", 600 if external else 1200, 60):
            status = 429
        scope = {**scope, "client": (str(ip), 0), "peer": str(peer),
                 "external": external}
        found = re.search(r"(?:^|;\s*)__Host-rcp_lang=(de|en)(?:;|$)",
                          dict(scope["headers"]).get(b"cookie", b"").decode("latin-1"))
        i18n.language.set(found[1] if found else "")
        if scope["type"] == "websocket":
            if status:
                return await send({"type": "websocket.close", "code": 1008})
            return await self.app(scope, receive, send)

        async def wrapped(msg):
            if msg["type"] == "http.response.start":
                keep = [h for h in msg["headers"] if h[0].lower() not in HEADERS]
                msg["headers"] = [*keep, *HEADERS.items(), (HSTS, hsts(peer, scope["headers"]))]
            await send(msg)
        app = PlainTextResponse(tr(why), status) if status else self.app
        await app(scope, receive, wrapped)


async def on_http_error(request: Request, exc: HTTPException):
    if request.url.path.startswith(("/admin", "/konto")):
        return message("Fehler", exc.detail, exc.status_code, came_from(request))
    return JSONResponse({"error": tr(exc.detail, cfg.language)}, exc.status_code)


async def on_oidc_error(request: Request, exc: OidcError):
    return JSONResponse({"error": tr(str(exc), cfg.language)}, 503)


async def on_error(request: Request, exc: Exception):
    return JSONResponse({"error": "Interner Fehler"}, 500)


async def health(request: Request):
    db.one("SELECT 1")
    return PlainTextResponse("ok")


@contextlib.asynccontextmanager
async def lifespan(app):
    async def loop():
        while True:
            try:
                db.cleanup(cfg.audit_days)
                tls.load()  # abgelaufen: zurück zur internen CA
            except sqlite3.Error:
                log.exception("Aufräumen fehlgeschlagen")
            await asyncio.sleep(3600)
    tasks = [asyncio.create_task(loop()), asyncio.create_task(notify.loop())]
    yield
    for task in tasks:
        task.cancel()
    await oidc.http.aclose()


from . import extra, notify  # noqa: E402  (brauchen dieses Modul)

G = "/{guid:str}"
ROUTES = [
    Route("/", root),
    Route("/healthz", health),
    Route("/api/login-options", login_options),
    Route("/api/login", login, methods=["POST"]),
    Route("/api/logout", logout, methods=["POST"]),
    Route("/api/currentUser", current_user, methods=["POST"]),
    Route("/api/oidc/auth", oidc_auth, methods=["POST"]),
    Route("/api/oidc/auth-query", oidc_query),
    Route("/api/oidc/callback", oidc_callback),
    Route("/oidc/start", oidc_start),
    Route("/oidc/confirm", oidc_confirm, methods=["POST"]),
    Route("/api/heartbeat", heartbeat, methods=["POST"]),
    Route("/api/sysinfo", sysinfo, methods=["POST"]),
    Route("/api/sysinfo_ver", sysinfo_ver, methods=["POST"]),
    Route("/api/audit/{kind}", audit, methods=["POST"]),
    Route("/api/users", users),
    Route("/api/peers", peers),
    Route("/api/device-group/accessible", device_groups),
    Route("/api/ab/settings", ab_settings, methods=["POST"]),
    Route("/api/ab/personal", ab_personal, methods=["POST"]),
    Route("/api/ab/shared/profiles", ab_shared, methods=["POST"]),
    Route("/api/ab/peers", ab_peers, methods=["POST"]),
    Route("/api/ab/tags" + G, ab_tags, methods=["POST"]),
    Route("/api/ab/peer/add" + G, ab_peer_add, methods=["POST"]),
    Route("/api/ab/peer/update" + G, ab_peer_update, methods=["PUT"]),
    Route("/api/ab/peer" + G, ab_peer_delete, methods=["DELETE"]),
    Route("/api/ab/tag/add" + G, ab_tag_add, methods=["POST"]),
    Route("/api/ab/tag/rename" + G, ab_tag_rename, methods=["PUT"]),
    Route("/api/ab/tag/update" + G, ab_tag_update, methods=["PUT"]),
    Route("/api/ab/tag" + G, ab_tag_delete, methods=["DELETE"]),
    WebSocketRoute("/ws/{kind}", ws_proxy),
    *extra.ROUTES,
    Route("/admin/login", admin_login, methods=["POST"]),
    Route("/admin/oidc", admin_oidc),
    Route("/admin/action", admin_action, methods=["POST"]),
    Route("/admin/user/{id:int}", user_page),
    Route("/admin/user/{id:int}/save", user_save, methods=["POST"]),
    Route("/admin/user/{id:int}/delete", user_delete, methods=["POST"]),
    Route("/admin/proxy", proxy_save, methods=["POST"]),
    Route("/admin/proxy/check", proxy_check, methods=["POST"]),
    Route("/proxycheck/{number}", proxy_arrived),
    Route("/admin/internet", internet_save, methods=["POST"]),
    Route("/admin/user/{id:int}/totp", totp_setup, methods=["POST"]),
    Route("/admin/backup", backup_download, methods=["POST"]),
    Route("/admin/log", log_download, methods=["POST"]),
    Route("/admin/job/{job:str}", job_start, methods=["POST"]),
    Route("/admin/key", key_save, methods=["POST"]),
    Route("/admin/cert", cert_upload, methods=["POST"]),
    Route("/admin/cert/remove", cert_remove, methods=["POST"]),
    Route("/admin/{tab:str}", extra.admin),
    Mount("/static", StaticFiles(directory=HERE / "static")),
]


def create_app(transport=None):
    global cfg, db, box, oidc, tls, proxies, limiter, internet, recent, account_outside, strict
    global admin_outside
    cfg = Config()
    box = Box(cfg.data_key)
    db = DB(cfg.db_path)
    oidc = Oidc(cfg, transport)
    load_domains()
    tls = Tls(db, box, cfg.host)
    tls.load()
    proxies = load_proxies()
    cfg.proxied = bool(proxies)
    internet = bool(db.one("SELECT 1 FROM meta WHERE name='internet'"))
    if not db.setting("outside_split"):
        # Daten aus der Zeit, als alles an einem Schalter hing: War er aus, bleibt auch der Rest zu
        if not internet:
            db.run("DELETE FROM meta WHERE name IN ('account_outside','admin_outside')")
        db.set("outside_split", b"1")
    account_outside = bool(db.setting("account_outside"))
    admin_outside = account_outside and bool(db.setting("admin_outside"))
    strict = bool(db.setting("strict"))
    i18n.default = cfg.language
    recent = Recent()
    challenges.clear()
    cut.clear()
    cutting.clear()
    notify.down.clear()
    notify.proxy_certs, notify.recheck = {}, True
    setups.clear()
    limiter = Limiter()
    app = Starlette(routes=ROUTES, lifespan=lifespan, exception_handlers={
        HTTPException: on_http_error, OidcError: on_oidc_error, Exception: on_error})
    return Gate(app)
