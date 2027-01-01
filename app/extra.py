# SPDX-License-Identifier: AGPL-3.0-only
"""Seiten der Verwaltung, Gruppen, gemeinsame Adressbücher, E-Mail und die Konto-Seite."""
import asyncio
import json
import re
import sqlite3
import zipfile
from datetime import datetime

from starlette.requests import Request
from starlette.responses import RedirectResponse, StreamingResponse
from starlette.routing import Route

from . import hostjobs, mail, notify
from . import main as m
from .core import check_password, hash_password, new_token, now
from .weakpw import weak_password

PER_PAGE = 100
HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
MAIL = re.compile(r"[^\s@<>\",;]{1,64}@[^\s@<>\",;]{1,190}")


def go(path: str) -> RedirectResponse:
    return RedirectResponse(path, 303)


def note(me, act: str, target: str = "") -> None:
    m.db.log("admin", "", {"user": me["name"], "act": act, "target": target[:64]})


# ---------- Seiten ----------

def devices(query) -> dict:
    """Geräteliste mit Suche. Alles liegt im Speicher, es geht um Hunderte, nicht Millionen."""
    find = query.get("q", "").strip().lower()[:64]
    group, state = query.get("gruppe", ""), query.get("status", "")
    domain = query.get("domain", "").lower()[:253]
    out, total, online, waiting = [], 0, 0, 0
    for row in m.db.all("SELECT d.*,u.name owner_name,g.name group_name FROM devices d "
                        "LEFT JOIN users u ON u.id=d.owner LEFT JOIN device_groups g "
                        "ON g.id=d.group_id ORDER BY d.approved, d.id"):
        info = json.loads(row["info"])
        dev = {**dict(row), "info": info, "viewer": m.viewer(info),
               "online": now() - row["last_seen"] < 60}
        total += 1
        online += dev["online"]
        waiting += not row["approved"]
        words = " ".join(str(x or "") for x in (
            row["id"], info.get("hostname"), info.get("os"), info.get("username"), row["ip"],
            row["owner_name"], row["group_name"])).lower()
        if (find and find not in words or group and str(row["group_id"] or 0) != group
                or state == "online" and not dev["online"] or state == "offline" and dev["online"]
                or state == "neu" and row["approved"] or domain and row["domain"] != domain):
            continue
        out.append(dev)
    return {"devices": out, "total": total, "online": online, "waiting": waiting,
            "f": {"q": find, "gruppe": group, "status": state, "domain": domain}}


def log_filter(form) -> tuple[str, list]:
    """WHERE-Teil fürs Protokoll. Alle Eingaben gehen als Parameter an SQLite."""
    where, args = ["1=1"], []
    if find := str(form.get("q", "")).strip()[:64]:
        like = "%" + re.sub(r"([\\%_])", r"\\\1", find) + "%"
        where.append(r"(data LIKE ? ESCAPE '\' OR device LIKE ? ESCAPE '\')")
        args += [like, like]
    if (kind := str(form.get("art", ""))) in m.KINDS:
        where.append("kind=?")
        args.append(kind)
    for name, sign, plus in (("von", ">=", 0), ("bis", "<", 86400)):
        try:
            day = datetime.strptime(str(form.get(name, "")), "%Y-%m-%d").replace(tzinfo=m.ZONE)
        except ValueError:
            continue
        where.append(f"ts{sign}?")
        args.append(int(day.timestamp()) + plus)
    return " AND ".join(where), args


def logs(query) -> dict:
    where, args = log_filter(query)
    count = m.db.one(f"SELECT COUNT(*) c FROM audit WHERE {where}", *args)["c"]  # nosec B608
    pages = max(1, -(-count // PER_PAGE))
    text = query.get("seite", "1")
    here = min(max(int(text), 1), pages) if text.isascii() and text.isdigit() and len(text) < 7 else 1
    rows = m.db.all(f"SELECT * FROM audit WHERE {where} ORDER BY n DESC LIMIT ? OFFSET ?",  # nosec B608
                    *args, PER_PAGE, (here - 1) * PER_PAGE)
    return {"logs": rows, "count": count, "pages": pages, "here": here, "kinds": m.KINDS,
            "f": {k: query.get(k, "")[:64] for k in ("q", "art", "von", "bis")}}


def running() -> list:
    # Meldet sich ein Gerät nicht mehr, ist auch seine Sitzung vorbei
    m.db.run("UPDATE conns SET ended=(SELECT last_seen FROM devices WHERE id=device) WHERE ended IS "
             "NULL AND (SELECT last_seen FROM devices WHERE id=device)<?", now() - 120)
    return m.db.all("SELECT c.*,d.info,u.name user,d.owner owner,p.owner peer_owner,p.info peer_info FROM conns c LEFT JOIN devices d ON d.id=c.device "
                    "LEFT JOIN devices p ON p.id=c.peer LEFT JOIN users u ON u.id=p.owner "
                    "WHERE c.ended IS NULL AND c.type>=0 ORDER BY c.started")


def leaving(sessions: list) -> set[int]:
    """Sitzungen, die gerade getrennt werden. Reagiert das Gerät nicht, zählt das nach 60 Sekunden nicht mehr."""
    return {s["n"] for s in sessions if now() - m.cutting.get(s["n"], 0) <= 60}


def groups() -> list:
    return m.db.all("SELECT g.*,(SELECT COUNT(*) FROM devices WHERE group_id=g.id) devs FROM "
                    "device_groups g ORDER BY g.name")


def people() -> list:
    return m.db.all("SELECT * FROM users ORDER BY name")


def tab_geraete(request):
    weak = [u["name"] for u in people() if not u["disabled"] and u["pw"] and not u["totp"]]
    live = running()
    return {**devices(request.query_params), "leaving": leaving(live), "groups": groups(), "people": people(),
            "weak": weak, "sessions": [{**dict(s), "info": json.loads(s["info"] or "{}")}
                                       for s in live],
            "past": [{**dict(s), "info": json.loads(s["info"] or "{}")} for s in m.db.all(
                "SELECT c.*,d.info FROM conns c LEFT JOIN devices d ON d.id=c.device WHERE "
                "c.ended IS NOT NULL AND c.type>=0 ORDER BY c.ended DESC LIMIT 20")]}


def tab_benutzer(request):
    find = request.query_params.get("q", "").strip().lower()[:64]
    rows = m.db.all("SELECT u.*,(SELECT COUNT(*) FROM tokens t WHERE t.user_id=u.id AND "
                    "t.expires>?) tokens FROM users u ORDER BY name", now())
    return {"users": [u for u in rows if find in f"{u['name']} {u['display']} {u['email']}".lower()],
            "f": {"q": find}, "signed_out": request.query_params.get("abgemeldet") == "1"}


def tab_gruppen(request):
    find = request.query_params.get("q", "").strip().lower()[:64]
    rows = m.db.all("SELECT g.*,(SELECT COUNT(*) FROM devices WHERE group_id=g.id) devs,"
                    "(SELECT COUNT(*) FROM group_users WHERE group_id=g.id) members,"
                    "(SELECT COUNT(*) FROM book_groups WHERE group_id=g.id) books FROM "
                    "device_groups g ORDER BY g.name")
    return {"groups": [g for g in rows if find in g["name"].lower()], "total": len(rows),
            "f": {"q": find}}


RULES = {0: "Kein Zugriff", 1: "Nur lesen", 2: "Lesen und schreiben", 3: "Voller Zugriff"}


def tab_adressbuecher(request):
    find = request.query_params.get("q", "").strip().lower()[:64]
    shares: dict[str, list] = {}
    for row in m.db.all("SELECT a.guid,a.rule,g.name FROM book_groups a JOIN device_groups g "
                        "ON g.id=a.group_id ORDER BY g.name"):
        shares.setdefault(row["guid"], []).append(row)
    rows = m.db.all("SELECT b.*,(SELECT COUNT(*) FROM ab_peers p WHERE p.guid=b.guid) n,"
                    "(SELECT COUNT(*) FROM book_access a WHERE a.guid=b.guid) single "
                    "FROM books b WHERE user_id IS NULL ORDER BY name")
    return {"books": [b for b in rows if find in f"{b['name']} {b['note']}".lower()],
            "total": len(rows), "shares": shares, "f": {"q": find}}


def access_of(user) -> dict:
    """Was ein Benutzer sieht, für seine Seite."""
    mine = {r["group_id"] for r in m.db.all("SELECT group_id FROM group_users WHERE user_id=?",
                                            user["id"])}
    devs = m.db.all(f"SELECT d.*,g.name group_name FROM devices d LEFT JOIN device_groups g ON "  # nosec B608
                    f"g.id=d.group_id WHERE d.approved=1 AND {m.SEES} ORDER BY d.id",
                    user["is_admin"], user["id"])
    return {"groups": groups(), "mine": mine, "books": m.shared_books(user),
            "devs": [{**dict(d), "info": json.loads(d["info"])} for d in devs]}


def tab_client(request):
    return {"client": m.client_config()}


def tab_zugriff(request):
    return {"proxies": [str(n).removesuffix("/32").removesuffix("/128") for n in m.proxies],
            "peer": request.scope["peer"], "seen": m.client_ip(request), "own": m.own_addresses(),
            "can_check": bool(m.single_proxies()),
            "proxy_certs": [(*key, *val) for key, val in notify.proxy_certs.items()], "domains": [{"name": h, "devs": m.db.one(
                "SELECT COUNT(*) c FROM devices WHERE domain=? AND last_seen>?", h,
                now() - 30 * 86400)["c"]} for h in m.cfg.hosts],
            "users": people(), "managed": hostjobs.manages_rustdesk()}


def tab_mail(request):
    error = (m.db.setting("mail_error") or b"").decode()
    when, _, why = error.partition(" ")
    return {"mail": notify.settings() or {}, "events": notify.EVENTS,
            "on": {e for e in notify.EVENTS if notify.enabled(e)},
            "waiting": m.db.one("SELECT COUNT(*) c FROM outbox")["c"],
            "error": why, "error_time": int(when) if when.isdigit() else 0}


def tab_backup(request):
    return {"system": hostjobs.status("system"), "everything": hostjobs.status("all"),
            "linux": hostjobs.system(), "busy": any(hostjobs.status(j)["busy"] for j in hostjobs.JOBS),
            "update": hostjobs.status("update"), "job": hostjobs.status("backup"),
            "restore": hostjobs.status("restore"), "delete": hostjobs.status("delete"),
            "check": hostjobs.status("check"), "server": hostjobs.status("rustdesk"),
            "release": hostjobs.release(), "managed": hostjobs.manages_rustdesk(),
            "server_release": hostjobs.server_release(),
            "backups": hostjobs.backups(), "plan": notify.plan(), "built": hostjobs.built(),
            "has_mail": bool(notify.settings())}


def tab_protokoll(request):
    return logs(request.query_params)


TABS = {"geraete": tab_geraete, "benutzer": tab_benutzer, "gruppen": tab_gruppen,
        "adressbuecher": tab_adressbuecher, "client": tab_client, "zugriff": tab_zugriff,
        "mail": tab_mail, "backup": tab_backup, "protokoll": tab_protokoll}


async def admin(request: Request):
    me = m.account(request)
    if not me:
        return m.page("login.html", error="", path="/admin/login")
    if not m.session(request):  # kein Admin, oder von aussen ohne 2FA
        return go("/konto")
    tab = request.path_params.get("tab", "geraete")
    if tab not in TABS:
        m.fail(404, "Diese Seite gibt es nicht")
    return m.page(f"tab_{tab}.html", me=me, tab=tab, tls=m.tls.info,
                  certs=[text for _, text in notify.cert_warnings()], internet=m.internet,
                  account_outside=m.account_outside, admin_outside=m.admin_outside,
                  strict=m.strict, **TABS[tab](request))


async def language(request: Request):
    if request.path_params["lang"] not in ("de", "en"):
        m.fail(404, "Diese Seite gibt es nicht")
    resp = go("/konto" if m.outside(request) and not m.session(request) else "/admin")
    m.set_cookie(resp, "__Host-rcp_lang", request.path_params["lang"], 365 * 86400)
    return resp


# ---------- Geräte, Gruppen, Sitzungen ----------

def number(form, name: str) -> int:
    value = str(form.get(name, ""))
    return int(value) if value.isascii() and value.isdigit() and len(value) < 10 else 0


async def device_page(request: Request):
    me = m.session(request)
    if not me:
        return go("/admin")
    row = m.db.one("SELECT * FROM devices WHERE id=?", request.path_params["id"])
    if not row:
        m.fail(404, "Gerät nicht gefunden")
    return m.page("device.html", me=me, d=row, info=json.loads(row["info"]), groups=groups(),
                  people=people(), past=m.db.all(
                      "SELECT * FROM conns WHERE device=? AND type>=0 ORDER BY n DESC LIMIT 20",
                      row["id"]))


async def device_save(request: Request):
    me, form = await m.admin_post(request, 5)
    did, group, owner = request.path_params["id"], number(form, "group"), number(form, "owner")
    try:
        m.db.run("UPDATE devices SET group_id=?,owner=? WHERE id=?", group or None, owner or None, did)
    except sqlite3.IntegrityError:
        m.fail(400, "Gruppe oder Benutzer gibt es nicht mehr")
    note(me, "assign", did)
    return go("/admin")


async def disconnect(request: Request):
    me, form = await m.admin_post(request, 5)
    row = m.db.one("SELECT * FROM conns WHERE n=? AND ended IS NULL", number(form, "n"))
    if row:
        m.cut_session(row)
        note(me, "disconnect", f"{row['peer']} > {row['device']}")
    return go("/admin#sitzungen")


def clean_name(form, reserved: tuple = ()) -> str:
    name = " ".join(m.text(form.get("name"), 64).split())
    if not name or name.lower() in reserved:
        m.fail(400, "Dieser Name geht nicht")
    return name


def pick(rows: list, find: str) -> dict:
    """Auswahlliste mit Suche. Mehr als 50 Treffer zeigt sie nicht, dafür ist die Suche da."""
    find = find.strip().lower()[:64]
    hits = [r for r in rows if find in r["text"].lower()]
    return {"q": find, "rows": hits[:50], "more": max(0, len(hits) - 50), "total": len(rows)}


def group_row(gid: int):
    row = m.db.one("SELECT * FROM device_groups WHERE id=?", gid)
    if not row:
        m.fail(404, "Diese Gruppe gibt es nicht mehr")
    return row


async def group_page(request: Request):
    me = m.session(request)
    if not me:
        return go("/admin")
    group = group_row(number(request.path_params, "id"))
    inside = {r["user_id"] for r in m.db.all("SELECT user_id FROM group_users WHERE group_id=?",
                                             group["id"])}
    users = [{"id": u["id"], "text": u["name"] + (f" ({u['display']})" if u["display"] else ""),
              "note": "", "in": u["id"] in inside} for u in people()]
    devs = []
    for d in m.db.all("SELECT d.*,g.name group_name FROM devices d LEFT JOIN device_groups g ON "
                      "g.id=d.group_id ORDER BY d.id"):
        name = json.loads(d["info"]).get("hostname") or ""
        devs.append({"id": d["id"], "text": f"{d['id']} {name}".strip(),
                     "note": d["group_name"] or "", "in": d["group_id"] == group["id"]})
    query = request.query_params
    return m.page("group.html", me=me, tab="gruppen", g=group,
                  members=[u for u in users if u["in"]], devs=[d for d in devs if d["in"]],
                  add_users=pick([u for u in users if not u["in"]], query.get("person", "")),
                  add_devs=pick([d for d in devs if not d["in"]], query.get("geraet", "")),
                  books=m.db.all("SELECT b.guid,b.name,a.rule FROM book_groups a JOIN books b ON "
                                 "b.guid=a.guid WHERE a.group_id=? ORDER BY b.name", group["id"]))


async def group_save(request: Request):
    me, form = await m.admin_post(request, 2000)
    act = form.get("act")
    if act == "strict":
        m.strict = form.get("on") == "1"
        m.db.set("strict", b"1" if m.strict else None)
        note(me, "strict", "ein" if m.strict else "aus")
        return go("/admin/gruppen")
    if act == "add":
        name = clean_name(form)
        try:
            gid = m.db.run("INSERT INTO device_groups(name) VALUES(?)", name).lastrowid
        except sqlite3.IntegrityError:
            m.fail(400, "Name ist schon vergeben")
        note(me, "group_add", name)
        return go(f"/admin/group/{gid}")
    group = group_row(number(form, "id"))
    gid, picked = group["id"], [str(x) for x in form.getlist("pick")]
    if act == "del":
        m.db.run("DELETE FROM device_groups WHERE id=?", gid)
        note(me, "group_del", group["name"])
        return go("/admin/gruppen")
    if act == "rename":
        try:
            m.db.run("UPDATE device_groups SET name=? WHERE id=?", clean_name(form), gid)
        except sqlite3.IntegrityError:
            m.fail(400, "Name ist schon vergeben")
    elif act in ("join", "leave"):
        for user in (u for u in people() if str(u["id"]) in picked):
            m.db.run("INSERT OR IGNORE INTO group_users VALUES(?,?)" if act == "join" else
                     "DELETE FROM group_users WHERE group_id=? AND user_id=?", gid, user["id"])
    elif act == "dev_in":
        for did in picked:
            m.db.run("UPDATE devices SET group_id=? WHERE id=?", gid, did)
    elif act == "dev_out":
        for did in picked:
            m.db.run("UPDATE devices SET group_id=NULL WHERE id=? AND group_id=?", did, gid)
    else:
        m.fail(400, "Unbekannte Aktion")
    note(me, "group_save", group["name"])
    return go(f"/admin/group/{gid}")


async def user_groups(request: Request):
    me, form = await m.admin_post(request, 2000)
    user = m.user_by_id(request)
    wanted = {str(x) for x in form.getlist("group")}
    m.db.run("DELETE FROM group_users WHERE user_id=?", user["id"])
    for group in groups():
        if str(group["id"]) in wanted:
            m.db.run("INSERT INTO group_users VALUES(?,?)", group["id"], user["id"])
    note(me, "edituser", user["name"])
    return go(f"/admin/user/{user['id']}#zugriff")


def book_row(guid: str):
    row = m.db.one("SELECT b.*,(SELECT COUNT(*) FROM ab_peers p WHERE p.guid=b.guid) n FROM books b "
                   "WHERE guid=? AND user_id IS NULL", guid)
    if not row:
        m.fail(404, "Dieses Adressbuch gibt es nicht mehr")
    return row


async def book_page(request: Request):
    me = m.session(request)
    if not me:
        return go("/admin")
    book = book_row(request.path_params["guid"])
    by_group = m.db.all("SELECT g.id,g.name,a.rule,(SELECT COUNT(*) FROM group_users WHERE "
                        "group_id=g.id) members FROM book_groups a JOIN device_groups g ON "
                        "g.id=a.group_id WHERE a.guid=? ORDER BY g.name", book["guid"])
    by_user = m.db.all("SELECT u.id,u.name,a.rule FROM book_access a JOIN users u ON u.id=a.user_id "
                       "WHERE a.guid=? ORDER BY u.name", book["guid"])
    taken, single = {g["id"] for g in by_group}, {u["id"] for u in by_user}
    everyone = people()
    can = []
    for user in everyone:
        rule = m.db.one(f"SELECT {m.RULE} rule FROM books b WHERE guid=?3", user["is_admin"],  # nosec B608
                        user["id"], book["guid"])["rule"]
        if rule and not user["disabled"]:
            can.append({"id": user["id"], "name": user["name"], "rule": rule,
                        "admin": user["is_admin"]})
    return m.page("book.html", me=me, tab="adressbuecher", b=book, by_group=by_group,
                  by_user=by_user, can=can, rules=RULES,
                  free_groups=[g for g in groups() if g["id"] not in taken],
                  free_users=[u for u in everyone if u["id"] not in single and not u["is_admin"]])


async def book_save(request: Request):
    me, form = await m.admin_post(request, 2000)
    act = form.get("act")
    if act in ("add", "rename"):
        # Diese Namen benutzt der Client selbst
        name = clean_name(form, ("my address book", "legacy address book", "mein adressbuch"))
        comment = m.text(form.get("note"), 200)
    if act == "add":
        guid = new_token()
        try:
            m.db.run("INSERT INTO books(guid,name,note) VALUES(?,?,?)", guid, name, comment)
        except sqlite3.IntegrityError:
            m.fail(400, "Name ist schon vergeben")
        note(me, "book_add", name)
        return go(f"/admin/book/{guid}")
    book = book_row(str(form.get("guid", "")))
    guid = book["guid"]
    if act == "del":
        m.db.run("DELETE FROM books WHERE guid=?", guid)
        note(me, "book_del", book["name"])
        return go("/admin/adressbuecher")
    if act == "rename":
        try:
            m.db.run("UPDATE books SET name=?,note=? WHERE guid=?", name, comment, guid)
        except sqlite3.IntegrityError:
            m.fail(400, "Name ist schon vergeben")
    elif act == "grant":
        who, rule = str(form.get("who", "")), number(form, "rule")
        if rule not in (m.READ, m.WRITE, m.FULL) or not re.fullmatch(r"[gu][0-9]{1,9}", who):
            m.fail(400, "Wähle eine Gruppe oder einen Benutzer")
        try:
            m.db.run("INSERT OR REPLACE INTO book_groups VALUES(?,?,?)" if who[0] == "g" else
                     "INSERT OR REPLACE INTO book_access VALUES(?,?,?)", guid, int(who[1:]), rule)
        except sqlite3.IntegrityError:
            m.fail(400, "Gruppe oder Benutzer gibt es nicht mehr")
    elif act == "rules":  # nur was im Formular steht, alles andere bleibt
        for key, value in form.items():
            if not re.fullmatch(r"[gu][0-9]{1,9}", key) or value not in ("0", "1", "2", "3"):
                continue
            table, column = (("book_groups", "group_id") if key[0] == "g"
                             else ("book_access", "user_id"))
            if value == "0":
                m.db.run(f"DELETE FROM {table} WHERE guid=? AND {column}=?", guid, int(key[1:]))  # nosec B608
            else:
                m.db.run(f"UPDATE {table} SET rule=? WHERE guid=? AND {column}=?", int(value),  # nosec B608
                         guid, int(key[1:]))
    else:
        m.fail(400, "Unbekannte Aktion")
    note(me, "book_save", book["name"])
    return go(f"/admin/book/{guid}")


# ---------- Domains ----------

async def domain_save(request: Request):
    me, form = await m.admin_post(request, 6)
    act, name = form.get("act"), str(form.get("domain", "")).strip().lower().rstrip(".")
    names = list(m.cfg.hosts)
    if act == "add":
        name = name.removeprefix("https://").rstrip("/")
        if (not HOST.fullmatch(name) or "." not in name or ".." in name
                or name.rsplit(".", 1)[1].isdigit()):
            m.fail(400, "Trage nur den Namen ein, zum Beispiel rustdesk.firma.ch")
        if name in names:
            m.fail(400, "Diese Domain gibt es schon")
        if len(names) >= 4:
            m.fail(400, "Mehr als 4 Domains gehen nicht. Entferne zuerst eine alte")
        m.save_domains([*names, name])
        note(me, "dom_add", name)
        return go("/admin/zugriff#domain")
    if name not in names:
        m.fail(404, "Diese Domain gibt es nicht mehr")
    if act == "check" or act == "main" and form.get("force") != "1":
        m.throttle(request, "proxycheck", 10, 60)
        results = await m.check_domain(name)
        ok = all(r[0] for r in results)
        if act == "check" or not ok:
            return m.page("proxycheck.html", me=me, results=results, ok=ok, host=name,
                          url=f"https://{name}", back="domain", ask=act == "main")
    if act == "main":
        m.save_domains([name, *(n for n in names if n != name)])
        note(me, "dom_main", name)
    elif act == "remove":
        if name == m.cfg.host:
            m.fail(400, "Die Hauptdomain lässt sich nicht entfernen. Wechsle zuerst auf eine andere")
        if name == m.via(request):
            m.fail(400, "Du benutzt diese Domain gerade selbst. Öffne die Verwaltung über die neue")
        if form.get("sure") != "1":
            return m.page("domain_remove.html", me=me, host=name, main=m.cfg.host, managed=hostjobs.manages_rustdesk(), devs=m.db.all(
                "SELECT id,info FROM devices WHERE domain=? AND last_seen>? ORDER BY id LIMIT 50",
                name, now() - 30 * 86400), load=json.loads)
        m.save_domains([n for n in names if n != name])
        note(me, "dom_del", name)
    else:
        m.fail(400, "Unbekannte Aktion")
    return go("/admin/zugriff#domain")


# ---------- E-Mail, Backup-Plan ----------

def mail_form(form) -> dict:
    cfg = {k: str(form.get(k, "")).strip()[:500] for k in mail.FIELDS}
    old = notify.settings() or {}
    if cfg["kind"] not in ("gmail", "m365", "smtp"):
        m.fail(400, "Wähle einen Anbieter")
    if cfg["kind"] == "smtp":
        if not HOST.fullmatch(cfg["host"]) or not cfg["port"].isdigit() or not (
                0 < int(cfg["port"]) < 65536) or cfg["security"] not in ("starttls", "ssl"):
            m.fail(400, "Server, Port oder Verschlüsselung ist ungültig")
    elif not MAIL.fullmatch(cfg["user"]):
        m.fail(400, "Trage bei Benutzername die vollständige E-Mail-Adresse ein")
    cfg["sender"] = cfg["sender"] or cfg["user"]
    to = mail.recipients(cfg)
    if not MAIL.fullmatch(cfg["sender"]) or not to or len(to) > 20 or not all(
            MAIL.fullmatch(x) for x in to):
        m.fail(400, "Absender oder Empfänger ist keine gültige E-Mail-Adresse")
    # Gespeicherte Geheimnisse gelten nur für denselben Server und dasselbe Konto weiter
    kept = all(cfg[k] == old.get(k) for k in ("kind", "host", "port", "user", "tenant", "client_id"))
    for key in ("password", "client_secret"):
        if not cfg[key] and kept:
            cfg[key] = old.get(key, "")
    if cfg["kind"] == "m365":
        if not re.fullmatch(r"[A-Za-z0-9.-]{3,100}", cfg["tenant"]) or not re.fullmatch(
                r"[0-9A-Fa-f-]{36}", cfg["client_id"]) or not cfg["client_secret"]:
            m.fail(400, "Microsoft 365 braucht Mandanten-ID, Anwendungs-ID und Client-Geheimnis")
    elif cfg["user"] and not cfg["password"]:
        m.fail(400, "Das Passwort fehlt. Nach einer Änderung an Server oder Konto musst du es neu "
                    "eingeben")
    return cfg


async def mail_save(request: Request):
    me, form = await m.admin_post(request, 30)
    act = form.get("act")
    if act == "events":
        on = [e for e in notify.EVENTS if form.get(e) == "1"]
        m.db.set("events", m.box.seal({"on": on, "known": list(notify.EVENTS)}))
        note(me, "events")
        return go("/admin/mail")
    if act == "off":
        for key in ("mail", "mail_error"):
            m.db.set(key, None)
        m.db.run("DELETE FROM outbox")
        note(me, "mail", "aus")
        return go("/admin/mail")
    if act == "test":
        m.throttle(request, "mailtest", 5, 300)
        cfg = notify.settings()
        if not cfg:
            m.fail(400, "Richte zuerst den E-Mail-Versand ein")
        try:
            await mail.send(cfg, f"[{m.cfg.host}] " + m.tr("Test vom RustDesk Control Panel"),
                            m.tr("Der E-Mail-Versand funktioniert."))
        except mail.MailError as exc:
            m.fail(502, str(exc))
        m.db.set("mail_error", None)
        return m.message("Test-E-Mail verschickt",
                         "Prüfe das Postfach der Empfänger, auch den Spam-Ordner.", back="/admin/mail")
    m.db.set("mail", m.box.seal(mail_form(form)))
    m.db.set("mail_error", None)
    note(me, "mail", str(form.get("kind")))
    return go("/admin/mail")


async def plan_save(request: Request):
    me, form = await m.admin_post(request, 6)
    every, hour = str(form.get("every", "")), number(form, "hour")
    if every not in ("off", "daily", "weekly") or hour > 23:
        m.fail(400, "Ungültiger Zeitplan")
    m.db.set("backup_plan", m.box.seal({"every": every, "hour": hour,
                                        "mail": form.get("mail") == "1"}))
    note(me, "plan")
    return go("/admin/backup")


async def backup_get(request: Request):
    me = m.session(request)
    if not me:
        return go("/admin")
    data = await asyncio.to_thread(hostjobs.backup_file, request.path_params["name"])
    if data is None:
        m.fail(404, "Dieses Backup gibt es nicht mehr")
    return m.download(data, request.path_params["name"], "application/octet-stream")


class Sink:
    """Nimmt die Ausgabe von zipfile entgegen, damit nie das ganze Archiv im Speicher liegt."""

    def __init__(self) -> None:
        self.parts: list[bytes] = []

    def write(self, data) -> int:
        self.parts.append(bytes(data))
        return len(data)

    def flush(self) -> None:
        pass

    def take(self) -> bytes:
        data, self.parts = b"".join(self.parts), []
        return data


def zipped(names: list[str]):
    sink = Sink()
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_STORED) as archive:  # verschlüsselt, packt nicht
        for name in names:
            if data := hostjobs.backup_file(name):
                archive.writestr(name, data)
                yield sink.take()
    yield sink.take()


async def backups_manage(request: Request):
    """Ausgewählte Backups herunterladen, löschen oder zurückspielen, die letzten zwei mit Rückfrage."""
    me, form = await m.admin_post(request, 200)
    known = {b["name"] for b in hostjobs.backups()}
    act = "restore" if form.get("restore") else str(form.get("act", ""))
    wanted = [form.get("restore")] if act == "restore" else form.getlist("name")
    names = sorted({str(n) for n in wanted} & known)
    if not names:
        m.fail(400, "Wähle zuerst mindestens ein Backup aus")
    if act == "download":
        if len(names) == 1:
            return go("/admin/backup/" + names[0])
        stamp = m.local_time(now(), "%Y-%m-%d-%H%M%S")
        return StreamingResponse(zipped(names), media_type="application/zip", headers={
            "content-disposition": f'attachment; filename="control-panel-backups-{stamp}.zip"'})
    if act not in ("delete", "restore"):
        m.fail(400, "Unbekannte Aktion")
    if not hostjobs.status(act)["ready"]:
        m.fail(400, "Der Dienst ist auf dem Server nicht installiert (install-service.sh)")
    if form.get("sure") != "1":
        return m.page("backup_confirm.html", me=me, act=act, names=names,
                      versions=hostjobs.versions(names[0]))
    if act == "restore" and me["pw"]:
        if not m.limiter.allow(f"konto|{me['id']}", 10, 900):
            m.fail(429, "Zu viele Anfragen")
        if not await check_password(str(form.get("old", "")), me["pw"]):
            m.fail(403, "Das aktuelle Passwort stimmt nicht")
    if any(hostjobs.status(j)["busy"] for j in hostjobs.JOBS):
        m.fail(409, "Der Dienst arbeitet gerade. Versuche es gleich noch einmal")
    back = act == "restore" and form.get("versions") == "1"
    if back and not hostjobs.versions(names[0]).get("possible"):
        m.fail(400, "Zu diesem Backup sind keine Versionen bekannt")
    if not hostjobs.request(act, names, back):
        m.fail(500, "Der Auftrag konnte nicht abgelegt werden. Rechte von control/in prüfen")
    for name in names:
        note(me, "restore" if act == "restore" else "backup_del", name)
    return go("/admin/backup")


# ---------- Konto-Seite für alle Benutzer ----------

# Meldet sich ein zweites Gerät mit derselben ID, soll ein Admin entscheiden, welches das echte ist
CONFLICT = "(d.mismatches>0 OR EXISTS(SELECT 1 FROM gateway g WHERE g.id=d.id AND g.uuid<>d.uuid))"


def my_sessions(me) -> list:
    """Sitzungen auf eigenen Geräten und solche, die von eigenen Geräten ausgehen."""
    return [s for s in running() if me["id"] in (s["owner"], s["peer_owner"])]


def my_device(me, did: str):
    """Eigenes Gerät. Ist es in einer Gruppe ohne den Besitzer, hat ein Admin das so festgelegt."""
    row = m.db.one(f"SELECT d.*,g.name group_name,{CONFLICT} conflict,"  # nosec B608
                   "d.group_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM group_users u WHERE "
                   "u.group_id=d.group_id AND u.user_id=d.owner) locked FROM devices d LEFT JOIN "
                   "device_groups g ON g.id=d.group_id WHERE d.id=? AND d.owner=?", did, me["id"])
    if not row:
        m.fail(404, "Gerät nicht gefunden")
    return row


def my_groups(me) -> list:
    return m.db.all("SELECT g.id,g.name FROM device_groups g JOIN group_users u ON u.group_id=g.id "
                    "WHERE u.user_id=? ORDER BY g.name", me["id"])


async def konto_device(request: Request):
    me = m.account(request)
    if not me:
        return go("/konto")
    row = my_device(me, request.path_params["id"])
    return m.page("konto_geraet.html", me=me, d=row, info=json.loads(row["info"]),
                  locked=row["locked"], groups=my_groups(me))


async def konto_device_save(request: Request):
    me, form = await m.admin_post(request, 5, who=m.account)
    row = my_device(me, request.path_params["id"])
    did, act = row["id"], form.get("act")
    if act == "group":
        group = number(form, "group")
        if row["locked"] or group and group not in [g["id"] for g in my_groups(me)]:
            m.fail(403, "Du kannst nur Gruppen wählen, in denen du Mitglied bist")
        m.db.run("UPDATE devices SET group_id=? WHERE id=? AND owner=?", group or None, did, me["id"])
        note(me, "assign", did)
    elif act == "remove":
        if row["conflict"]:  # sonst liesse sich die Prüfung durch den Admin so umgehen
            m.fail(403, "ID wird doppelt verwendet, der Admin muss das prüfen")
        m.remove_device(did)
        m.db.run("DELETE FROM tokens WHERE device=? AND user_id=?", did, me["id"])
        note(me, "remove", did)
    else:
        m.fail(400, "Unbekannte Aktion")
    return go("/konto#geraete")


async def konto(request: Request):
    me = m.account(request)
    if not me:
        return m.page("login.html", error="", path="/konto/login")
    return m.page("konto.html", me=me, codes_left=m.db.one(
        "SELECT COUNT(*) c FROM recovery WHERE user_id=?", me["id"])["c"],
        devices=m.db.all(f"SELECT d.id,d.info,d.approved,g.name group_name,{CONFLICT} conflict FROM devices d "  # nosec B608
                         "LEFT JOIN device_groups g ON g.id=d.group_id WHERE d.owner=? ORDER BY d.approved,d.id", me["id"]),
        sessions=[{**dict(s), "info": json.loads(s["info"] or "{}"), "peer_info": json.loads(s["peer_info"] or "{}")}
                  for s in my_sessions(me)], leaving=leaving(my_sessions(me)), now=now,
        tokens=m.db.all("SELECT t.rowid n,t.device,t.expires,d.info FROM tokens t LEFT JOIN devices d "
                        "ON d.id=t.device WHERE t.user_id=? AND t.expires>? ORDER BY t.expires DESC",
                        me["id"], now()), system=m.system, load=json.loads, can_admin=bool(m.session(request)))


async def konto_save(request: Request):
    me, form = await m.admin_post(request, 8, who=m.account)
    act = form.get("act")
    if act == "logout":
        m.db.run("DELETE FROM sessions WHERE hash=?", me["hash"])
        return go("/konto")
    if act == "revoke":
        m.db.run("DELETE FROM tokens WHERE rowid=? AND user_id=?", number(form, "n"), me["id"])
        return go("/konto")
    if act == "cut":
        for row in my_sessions(me):
            if row["n"] == number(form, "n"):
                m.cut_session(row)
                note(me, "disconnect", f"{row['peer']} > {row['device']}")
        return go("/konto#sitzungen")
    if act == "approve":  # nur eigene Geräte. Besitzer wird, wer sich darauf in RustDesk anmeldet
        did = str(form.get("target", ""))[:64]
        if not m.db.run(f"UPDATE devices AS d SET approved=1 WHERE d.id=? AND d.owner=? AND "  # nosec B608
                        f"d.approved=0 AND NOT {CONFLICT}", did, me["id"]).rowcount:
            m.fail(403, "Dieses Gerät kannst du nicht freigeben. Wende dich an den Admin")
        note(me, "approve", did)
        return go("/konto#geraete")
    if me["pw"] is None:
        m.fail(400, f"Dieses Konto wird in {m.cfg.oidc_name} verwaltet")
    if act == "confirm":
        return m.totp_steps(me, me, form, "/konto")
    # Alles Weitere verlangt das Passwort, damit ein offener Browser nicht genügt
    if not m.limiter.allow(f"konto|{me['id']}", 10, 900):
        m.fail(429, "Zu viele Anfragen")
    if not await check_password(str(form.get("old", "")), me["pw"]):
        m.fail(403, "Das aktuelle Passwort stimmt nicht")
    if act == "password":
        new = str(form.get("password", ""))
        if not 12 <= len(new) <= 1024 or new != str(form.get("repeat", "")):
            m.fail(400, "Das neue Passwort ist zu kurz oder nicht gleich wiederholt")
        if weak_password(new, me["name"], m.cfg.host):
            m.fail(400, "Dieses Passwort ist zu leicht zu erraten. Wähle ein anderes")
        m.db.run("UPDATE users SET pw=? WHERE id=?", await asyncio.to_thread(hash_password, new),
                 me["id"])
        m.sign_out(me["id"], me["hash"])
        note(me, "password", me["name"])
        return m.message("Passwort geändert", "Melde dich in RustDesk auf deinen Geräten neu an.",
                         back="/konto")
    if act == "start":
        m.setups.pop(me["id"], None)
        return m.totp_steps(me, me, form, "/konto")
    if act == "codes" and me["totp"]:
        return m.page("codes.html", me=me, u=me, codes=m.recovery_codes(me["id"]), base="/konto")
    if act == "off" and me["totp"]:
        if me["is_admin"] and m.outside(request):
            m.fail(403, "Admins können 2FA nur intern entfernen")
        m.drop_totp(me["id"])
        note(me, "2fa_off", me["name"])
        return go("/konto")
    m.fail(400, "Unbekannte Aktion")


ROUTES = [
    Route("/admin", admin),
    Route("/konto", konto),
    Route("/konto", konto_save, methods=["POST"]),
    Route("/konto/geraet/{id:str}", konto_device),
    Route("/konto/geraet/{id:str}", konto_device_save, methods=["POST"]),
    Route("/konto/login", m.admin_login, methods=["POST"]),
    Route("/sprache/{lang:str}", language),
    Route("/admin/device/{id:str}", device_page),
    Route("/admin/device/{id:str}", device_save, methods=["POST"]),
    Route("/admin/disconnect", disconnect, methods=["POST"]),
    Route("/admin/group/{id:str}", group_page),
    Route("/admin/user/{id:int}/groups", user_groups, methods=["POST"]),
    Route("/admin/book/{guid:str}", book_page),
    Route("/admin/group", group_save, methods=["POST"]),
    Route("/admin/book", book_save, methods=["POST"]),
    Route("/admin/domain", domain_save, methods=["POST"]),
    Route("/admin/mail", mail_save, methods=["POST"]),
    Route("/admin/plan", plan_save, methods=["POST"]),
    Route("/admin/backups", backups_manage, methods=["POST"]),
    Route("/admin/backup/{name:str}", backup_get),
]
