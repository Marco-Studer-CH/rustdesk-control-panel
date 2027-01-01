import asyncio, base64, hashlib, json, re, time
from urllib.parse import parse_qs, urlsplit
from pathlib import Path

import httpx, jwt, pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import app.main as m
from app.core import hash_password, now, digest


def panel_text(c):
    """Alle Seiten der Verwaltung hintereinander."""
    return "".join(c.get("/admin/" + t).text for t in m.extra.TABS)


URL = "https://rd.lan:21443"
ISS = "https://auth.lan/application/o/panel/"
KEY = rsa.generate_private_key(65537, 2048)
EVIL = rsa.generate_private_key(65537, 2048)
UU, UU2 = "dXVpZC1hbGljZQ==", "dXVpZC1ldmls"
PW = hash_password("korrekt-pferd-batterie")


class Idp:
    def __init__(self):
        self.claims, self.sign, self.alg, self.challenge, self.meta = {}, KEY, "RS256", None, {}
        self.nonce = None
    def __call__(self, req):
        p = req.url.path
        if p.endswith("openid-configuration"):
            return httpx.Response(200, json={"issuer": ISS, "authorization_endpoint": "https://auth.lan/application/o/authorize/",
                "token_endpoint": "https://auth.lan/application/o/token/", "jwks_uri": ISS + "jwks/",
                "userinfo_endpoint": "https://auth.lan/application/o/userinfo/", **self.meta})
        if p.endswith("/jwks/"):
            k = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
            return httpx.Response(200, json={"keys": [{**k, "kid": "k1", "use": "sig", "alg": "RS256"}]})
        if p.endswith("/token/"):
            f = parse_qs(req.content.decode())
            ch = base64.urlsafe_b64encode(hashlib.sha256(f["code_verifier"][0].encode()).digest()).rstrip(b"=").decode()
            assert ch == self.challenge and f["client_secret"] == ["s3cret"]
            c = {"iss": ISS, "aud": "cid", "sub": "u-1", "iat": now(), "exp": now() + 300, "nonce": self.nonce,
                 "preferred_username": "carla", "name": "Carla", "groups": ["rd-admin"], **self.claims}
            c = {k: v for k, v in c.items() if v is not None}
            key = "x" * 40 if self.alg == "HS256" else self.sign
            return httpx.Response(200, json={"id_token": jwt.encode(c, None if self.alg == "none" else key, self.alg, {"kid": "k1"}), "access_token": "a"})
        return httpx.Response(200, json={"sub": "u-1", "groups": ["rd-admin"]})


@pytest.fixture
def env(tmp_path, monkeypatch):
    (tmp_path / "data_key").write_text(Fernet.generate_key().decode())
    (tmp_path / "oidc_client_secret").write_text("s3cret\n")
    for k, v in dict(PUBLIC_URL=URL, SECRETS_DIR=str(tmp_path), DB_PATH=str(tmp_path / "t.db"), OIDC_ISSUER=ISS,
                     OIDC_CLIENT_ID="cid", OIDC_ADMIN_GROUP="rd-admin", OIDC_USER_GROUP="rd-user").items():
        monkeypatch.setenv(k, v)
    idp = Idp()
    app = m.create_app(httpx.MockTransport(idp))
    for name, adm in (("alice", 0), ("bob", 0), ("root", 1)):
        m.db.run("INSERT INTO users(name,pw,is_admin,created) VALUES(?,?,?,1)", name, PW, adm)
    with TestClient(app, base_url=URL, follow_redirects=False, client=("10.0.0.5", 5)) as c:
        yield c, idp, app


def login(c, name="alice", did="111", uuid=UU):
    r = c.post("/api/login", json={"username": name, "password": "korrekt-pferd-batterie", "id": did, "uuid": uuid, "type": "account"})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def start(c, idp, r_url):
    r = c.get(r_url)
    assert r.status_code == 302, r.text
    q = parse_qs(urlsplit(r.headers["location"]).query)
    idp.nonce, idp.challenge = q["nonce"][0], q["code_challenge"][0]
    assert q["redirect_uri"] == [URL + "/api/oidc/callback"] and q["code_challenge_method"] == ["S256"]
    return q["state"][0]


def device_flow(c, idp):
    r = c.post("/api/oidc/auth", json={"op": "authentik", "id": "111", "uuid": UU, "deviceInfo": {"name": "PC<script>"}}).json()
    return r["code"], start(c, idp, r["url"])


def poll(c, code, did="111", uuid=UU):
    return c.get("/api/oidc/auth-query", params={"code": code, "id": did, "uuid": uuid}).json()


def test_login_and_token(env):
    c, *_ = env
    assert c.get("/api/login-options").json() == ["oidc/authentik"]
    h = login(c)
    u = c.post("/api/currentUser", headers=h, json={}).json()
    assert u["name"] == "alice" and u["info"] == {} and not u["is_admin"]
    raw = h["Authorization"][7:]
    assert raw not in str([tuple(r) for r in m.db.all("SELECT * FROM tokens")])
    assert c.post("/api/logout", headers=h).status_code == 200
    assert c.post("/api/currentUser", headers=h, json={}).status_code == 401


def test_every_user_endpoint_needs_token(env):
    c, *_ = env
    for meth, p in [("POST", "currentUser"), ("POST", "logout"), ("GET", "users"), ("GET", "peers"), ("GET", "device-group/accessible"),
                    ("POST", "ab/settings"), ("POST", "ab/personal"), ("POST", "ab/shared/profiles"), ("POST", "ab/peers"), ("POST", "ab/tags/x"),
                    ("POST", "ab/peer/add/x"), ("PUT", "ab/peer/update/x"), ("DELETE", "ab/peer/x"), ("POST", "ab/tag/add/x"),
                    ("PUT", "ab/tag/rename/x"), ("PUT", "ab/tag/update/x"), ("DELETE", "ab/tag/x")]:
        for h in ({}, {"Authorization": "Bearer falsch"}):
            assert c.request(meth, "/api/" + p, headers=h).status_code == 401, p


def test_expired_and_disabled(env):
    c, *_ = env
    h = login(c)
    m.db.run("UPDATE users SET disabled=1 WHERE name='alice'")
    assert c.get("/api/users", headers=h).status_code == 401
    m.db.run("UPDATE users SET disabled=0"); m.db.run("UPDATE tokens SET expires=1")
    assert c.get("/api/users", headers=h).status_code == 401


def test_bruteforce_limited(env):
    c, *_ = env
    codes = [c.post("/api/login", json={"username": "alice", "password": "x"}).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[-1] == 429


def test_sysinfo_overwrite_blocked(env):
    """Die Lücke aus rustdesk-api <= 2.7: fremde Geräteeinträge überschreiben und übernehmen."""
    c, *_ = env
    assert c.post("/api/heartbeat", json={"id": "111", "uuid": UU}).json() == {"sysinfo": True}
    assert c.post("/api/sysinfo", json={"id": "111", "uuid": UU, "hostname": "echt", "os": "Windows / 11"}).text == "SYSINFO_UPDATED"
    assert c.post("/api/heartbeat", json={"id": "111", "uuid": UU}).json() == {}
    for body in ({"id": "111", "uuid": UU2, "hostname": "evil"}, {"id": "111", "hostname": "evil"}):
        assert c.post("/api/sysinfo", json=body).status_code in (400, 403)
    login(c, "bob", "111", UU2)
    d = m.db.one("SELECT * FROM devices WHERE id='111'")
    assert json.loads(d["info"])["hostname"] == "echt" and d["owner"] is None and d["mismatches"] == 1
    ha = login(c, "alice"); login(c, "bob")
    assert c.get("/api/peers", headers=ha).json()["total"] == 0  # noch nicht freigegeben
    m.db.run("UPDATE devices SET approved=1")
    p = c.get("/api/peers", headers=ha).json()
    assert p["data"][0]["info"]["device_name"] == "echt" and UU not in json.dumps(p)
    assert c.get("/api/peers", headers=login(c, "bob")).json()["total"] == 0  # Besitzer bleibt alice


def test_audit(env):
    c, *_ = env
    c.post("/api/sysinfo", json={"id": "111", "uuid": UU})
    ev = {"id": "111", "uuid": UU, "action": "new", "ip": "10.0.0.9", "nonce": "n1", "conn_id": 4, "peer": ["222", "Bob"]}
    assert c.post("/api/audit/conn", json=ev).status_code == 403
    m.db.run("UPDATE devices SET approved=1")
    for _ in range(2):
        r = c.post("/api/audit/conn", json=ev); assert r.status_code == 200 and r.text == ""
    rows = m.db.all("SELECT * FROM audit WHERE kind='conn'")
    assert len(rows) == 1 and UU not in rows[0]["data"] and json.loads(rows[0]["data"])["peer"] == '["222", "Bob"]'


def test_pending_cap(env):
    c, *_ = env
    codes = [c.post("/api/sysinfo", json={"id": f"d{i}", "uuid": UU}).status_code for i in range(m.MAX_PENDING + 1)]
    assert codes[-1] == 429 and codes[-2] == 200


def test_address_book(env):
    c, *_ = env
    a, b = login(c), login(c, "bob")
    g = c.post("/api/ab/personal", headers=a).json()["guid"]
    assert g == c.post("/api/ab/personal", headers=a).json()["guid"]
    assert c.post(f"/api/ab/tag/add/{g}", headers=a, json={"name": "server", "color": 4278190335}).text == ""
    assert c.post(f"/api/ab/peer/add/{g}", headers=a, json={"id": "222", "alias": "NAS", "hash": "GEHEIM", "password": "nie", "tags": ["server"], "x": 1}).text == ""
    assert c.put(f"/api/ab/peer/update/{g}", headers=a, json={"id": "222", "note": "Keller"}).text == ""
    assert c.put(f"/api/ab/tag/rename/{g}", headers=a, json={"old": "server", "new": "srv"}).text == ""
    p = c.post(f"/api/ab/peers?ab={g}&current=1&pageSize=100", headers=a).json()
    assert p == {"total": 1, "data": [{"id": "222", "alias": "NAS", "hash": "GEHEIM", "tags": ["srv"], "note": "Keller"}]}
    assert b"GEHEIM" not in m.db.one("SELECT blob FROM ab_peers")["blob"]
    for meth, path, js in [("POST", f"peers?ab={g}", None), ("POST", f"tags/{g}", None), ("POST", f"peer/add/{g}", {"id": "9"}),
                           ("PUT", f"peer/update/{g}", {"id": "222"}), ("DELETE", f"peer/{g}", ["222"]), ("DELETE", f"tag/{g}", ["srv"])]:
        assert c.request(meth, "/api/ab/" + path, headers=b, json=js).status_code == 403, path
    assert c.request("DELETE", f"/api/ab/tag/{g}", headers=a, json=["srv"]).text == ""
    assert c.request("DELETE", f"/api/ab/peer/{g}", headers=a, json=["222"]).text == ""
    assert c.post(f"/api/ab/peers?ab={g}", headers=a).json()["total"] == 0


def test_oidc_device_login(env):
    c, idp, _ = env
    code, state = device_flow(c, idp)
    assert "No authed oidc is found" in poll(c, code)["error"]
    r = c.get("/api/oidc/callback", params={"state": state, "code": "z"})
    assert r.status_code == 200 and "PC&lt;script&gt;" in r.text and "<script>" not in r.text
    assert "error" in poll(c, code)  # erst nach Bestätigung
    f = dict(re.findall(r'name="(f|csrf)" value="([^"]+)"', r.text))
    assert c.post("/oidc/confirm", data={**f, "ok": "1"}, headers={"origin": "https://evil"}).status_code == 403
    assert c.post("/oidc/confirm", data={**f, "csrf": "x", "ok": "1"}, headers={"origin": URL}).status_code == 400
    assert "Angemeldet" in c.post("/oidc/confirm", data={**f, "ok": "1"}, headers={"origin": URL}).text
    assert "error" in poll(c, code, uuid=UU2)
    b = poll(c, code)
    assert b["type"] == "access_token" and b["user"]["is_admin"] and b["user"]["name"] == "carla"
    assert "error" in poll(c, code)  # nur einmal
    assert c.get("/api/oidc/callback", params={"state": state, "code": "z"}).status_code == 400


def test_oidc_other_browser_rejected(env):
    c, idp, app = env
    code, state = device_flow(c, idp)
    c.cookies.clear()
    assert c.get("/api/oidc/callback", params={"state": state, "code": "z"}).status_code == 400
    assert "error" in poll(c, code)


@pytest.mark.parametrize("change", [
    {"claims": {"nonce": "falsch"}}, {"claims": {"aud": "andere"}}, {"claims": {"iss": "https://evil/"}}, {"claims": {"exp": 1000}},
    {"claims": {"sub": None}}, {"claims": {"groups": ["andere"]}}, {"claims": {"groups": "rd-admin"}}, {"sign": EVIL}, {"alg": "HS256"}, {"alg": "none"}])
def test_oidc_bad_tokens(env, change):
    c, idp, _ = env
    for k, v in change.items():
        setattr(idp, k, v)
    code, state = device_flow(c, idp)
    assert c.get("/api/oidc/callback", params={"state": state, "code": "z"}).status_code == 403
    assert "abgelehnt" in poll(c, code)["error"]
    assert not m.db.one("SELECT 1 FROM users WHERE sub IS NOT NULL")


def test_oidc_insecure_endpoint(env):
    c, idp, _ = env
    idp.meta = {"authorization_endpoint": "http://auth.lan/a"}
    r = c.post("/api/oidc/auth", json={"id": "111", "uuid": UU}).json()
    assert c.get(r["url"]).status_code == 502


def test_oidc_does_not_take_over_local_name(env):
    c, idp, _ = env
    idp.claims = {"preferred_username": "root"}
    _, state = device_flow(c, idp)
    c.get("/api/oidc/callback", params={"state": state, "code": "z"})
    u = m.db.one("SELECT * FROM users WHERE sub='u-1'")
    assert u["name"].startswith("root-") and m.db.one("SELECT sub FROM users WHERE name='root'")["sub"] is None


def admin_login(c, name="root"):
    return c.post("/admin/login", data={"name": name, "password": "korrekt-pferd-batterie"}, headers={"origin": URL})


def test_admin(env):
    c, idp, _ = env
    assert "Lokal anmelden" in panel_text(c)
    assert c.post("/admin/login", data={"name": "root", "password": "korrekt-pferd-batterie"}).status_code == 403  # Origin fehlt
    assert admin_login(c, "alice").headers["location"] == "/konto"  # ohne Admin-Rechte nur das eigene Konto
    assert c.get("/admin").headers["location"] == "/konto" and c.get("/admin/user/1").status_code == 303
    own = re.search(r'name="csrf" value="([^"]+)"', c.get("/konto").text)[1]
    for p in ("action", "group", "book", "mail", "plan", "log", "backup", "job/update", "internet", "proxy", "disconnect", "user/1/save", "device/1"):
        assert c.post("/admin/" + p, data={"csrf": own}, headers={"origin": URL}).status_code == 403, p
    c.cookies.clear()
    r = admin_login(c)
    ck = r.headers["set-cookie"]
    assert r.status_code == 303 and all(x in ck for x in ("__Host-", "HttpOnly", "Secure", "SameSite=lax"))
    c.post("/api/sysinfo", json={"id": "111", "uuid": UU, "hostname": "<img src=x>"})
    html = panel_text(c)
    assert "<img src=x" not in html and "&lt;img" in html
    csrf = re.search(r'name="csrf" value="([^"]+)"', html)[1]
    o = {"origin": URL}
    assert c.post("/admin/action", data={"act": "approve", "target": "111"}, headers=o).status_code == 403
    assert c.post("/admin/action", data={"act": "approve", "target": "111", "csrf": csrf}).status_code == 403
    assert c.post("/admin/action", data={"act": "approve", "target": "111", "csrf": csrf}, headers=o).status_code == 303
    assert m.db.one("SELECT approved FROM devices")["approved"] == 1
    assert c.post("/admin/action", data={"act": "adduser", "name": "neu", "password": "kurz", "csrf": csrf}, headers=o).status_code == 400
    assert c.post("/admin/action", data={"act": "adduser", "name": "neu", "password": "lang-genug-123", "csrf": csrf}, headers=o).status_code == 303
    login(c); aid = m.db.one("SELECT id FROM users WHERE name='alice'")["id"]
    c.post("/admin/action", data={"act": "toggle", "target": aid, "csrf": csrf}, headers=o)
    assert not m.db.one("SELECT 1 FROM tokens WHERE user_id=?", aid)
    m.db.run("UPDATE users SET is_admin=0 WHERE name='root'")
    assert c.get("/admin").headers["location"] == "/konto"  # entzogene Rechte wirken sofort


def test_admin_oidc(env):
    c, idp, _ = env
    state = start(c, idp, c.get("/admin/oidc").headers["location"])
    assert c.get("/api/oidc/callback", params={"state": state, "code": "z"}).status_code == 303
    assert "Geräte" in panel_text(c)


def test_garbage(env):
    c, *_ = env
    h = login(c)
    for raw in (b"{", b"[]", b"1", b"[" * 100000, b"\xff\xfe"):
        for p in ("/api/login", "/api/sysinfo", "/api/heartbeat", "/api/audit/conn", "/api/oidc/auth"):
            assert c.post(p, content=raw).status_code in (400, 429), (p, raw[:5])
    assert c.post("/api/sysinfo", content=b"a" * 300000).status_code == 413
    assert c.get("/api/users?current=-1&pageSize=99999999999999", headers=h).status_code == 200
    assert c.post("/api/sysinfo", json={"id": "../x' OR 1=1", "uuid": UU}).status_code == 400
    r = c.get("/static/../core.py"); assert r.status_code == 404
    assert "default-src 'none'" in c.get("/admin").headers["content-security-policy"]


def test_config_guards(env, monkeypatch):
    for k, v in (("PUBLIC_URL", "http://rd.lan"), ("PUBLIC_URL", "https://rd.lan:21114"), ("OIDC_ISSUER", "http://auth.lan/")):
        with monkeypatch.context() as mp:
            mp.setenv(k, v)
            with pytest.raises(SystemExit):
                m.Config()


def test_gate(env):
    c, _, app = env
    assert c.get("/healthz").text == "ok"
    assert c.get("/healthz", headers={"host": "evil.lan"}).status_code == 421
    for ip, want in (("8.8.8.8", 404), ("2001:db8::1", 404), ("::ffff:192.168.1.2", 200), ("fd00::1", 200)):
        r = TestClient(app, base_url=URL, client=(ip, 1)).get("/healthz", headers={"x-forwarded-for": "10.0.0.1", "x-real-ip": "10.0.0.1"})
        assert r.status_code == want, ip


def test_spoofed_ip_headers_ignored(env):
    c, *_ = env
    c.post("/api/login", json={"username": "a", "password": "b"}, headers={"x-real-ip": "6.6.6.6", "x-forwarded-for": "6.6.6.6"})
    assert json.loads(m.db.one("SELECT data FROM audit")["data"])["ip"] == "10.0.0.5"


def test_ws_rejected(env):
    c, *_ = env
    from starlette.websockets import WebSocketDisconnect
    m.cfg.ws = {"id": "127.0.0.1:1", "relay": ""}
    for path, h in (("/ws/id", {"origin": "https://evil"}), ("/ws/relay", {}), ("/ws/x", {}), ("/ws/id", {"host": "evil"})):
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect(path, headers=h):
                pass
    assert m.ws_open == {}


def panel(c):
    assert admin_login(c).status_code == 303
    return re.search(r'name="csrf" value="([^"]+)"', panel_text(c))[1], {"origin": URL}


def uid(name):
    return m.db.one("SELECT id FROM users WHERE name=?", name)["id"]


def test_user_edit(env):
    c, *_ = env
    h = login(c); csrf, o = panel(c); a = uid("alice")
    assert "alice" in c.get(f"/admin/user/{a}").text and c.get("/admin/user/999").status_code == 404
    base = {"csrf": csrf, "name": "alice", "display": "<b>A", "email": "a@x.ch", "role": "user"}
    assert c.post(f"/admin/user/{a}/save", data=base, headers=o).status_code == 303
    assert c.get("/api/users", headers=h).status_code == 200  # Anzeigename ändert keine Anmeldung
    assert "&lt;b&gt;A" in c.get(f"/admin/user/{a}").text
    assert c.post(f"/admin/user/{a}/save", data={**base, "name": "bob"}, headers=o).status_code == 400
    assert c.post(f"/admin/user/{a}/save", data={**base, "password": "kurz"}, headers=o).status_code == 400
    assert c.post(f"/admin/user/{a}/save", data={**base, "csrf": "x"}, headers=o).status_code == 403
    assert c.post(f"/admin/user/{a}/save", data=base).status_code == 403
    assert c.post(f"/admin/user/{a}/save", data={**base, "password": "neues-passwort-1"}, headers=o).status_code == 303
    assert c.get("/api/users", headers=h).status_code == 401
    assert c.post("/api/login", json={"username": "alice", "password": "neues-passwort-1"}).status_code == 200
    assert c.post(f"/admin/user/{uid('root')}/save", data={**base, "name": "root"}, headers=o).status_code == 400
    m.db.run("INSERT INTO users(name,iss,sub,created) VALUES('sso','i','s',1)")
    assert c.post(f"/admin/user/{uid('sso')}/save", data={**base, "name": "sso", "role": "admin"}, headers=o).status_code == 400


def test_user_delete(env):
    c, *_ = env
    c.post("/api/sysinfo", json={"id": "111", "uuid": UU}); h = login(c)
    g = c.post("/api/ab/personal", headers=h).json()["guid"]
    c.post(f"/api/ab/peer/add/{g}", headers=h, json={"id": "5"})
    csrf, o = panel(c); a = uid("alice")
    assert c.post(f"/admin/user/{a}/delete", data={"csrf": "x"}, headers=o).status_code == 403
    assert c.post(f"/admin/user/{uid('root')}/delete", data={"csrf": csrf}, headers=o).status_code == 400
    assert c.post(f"/admin/user/{a}/delete", data={"csrf": csrf}, headers=o).status_code == 303
    assert c.get("/api/users", headers=h).status_code == 401
    for t in ("tokens WHERE user_id=%d" % a, "books", "ab_peers"):
        assert not m.db.one("SELECT 1 FROM " + t)
    d = m.db.one("SELECT * FROM devices"); assert d["id"] == "111" and d["owner"] is None
    c.cookies.clear()
    assert c.get("/admin/user/1").status_code == 303
    assert c.post("/admin/user/2/delete", data={"csrf": csrf}, headers=o).status_code == 403


def make_cert(names, days=60, key=None, issuer=None, ca=False):
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    key = key or ec.generate_private_key(ec.SECP256R1())
    n = lambda v: x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, v)])
    t = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(n(names[0])).issuer_name(issuer[0].subject if issuer else n(names[0]))
         .public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(t - dt.timedelta(days=90))
         .not_valid_after(t + dt.timedelta(days=days)).add_extension(x509.SubjectAlternativeName([x509.DNSName(x) for x in names]), False)
         .add_extension(x509.BasicConstraints(ca, None), True))
    cert = b.sign(issuer[1] if issuer else key, hashes.SHA256())
    pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption())
    return cert, key, cert.public_bytes(ser.Encoding.PEM), pem


def test_cert_upload(env):
    import io, zipfile
    c, *_ = env
    root = make_cert(["Root"], ca=True); mid = make_cert(["Mid"], issuer=root, ca=True)
    leaf = make_cert(["rd.lan"], issuer=mid); wild = make_cert(["*.home.x.io"])[0]; other = make_cert(["rd.lan"])
    csrf, o = panel(c)
    def up(*files, force="1", tok=csrf, **kw):
        return c.post("/admin/cert", data={"csrf": tok, "force": force}, files=[("files", ("x", f)) for f in files], headers=o, **kw)
    bad = {"Schlüssel": [leaf[2]], "Kein Zertifikat": [leaf[3]], "gehört nicht": [leaf[2], other[3]],
           "gilt nicht": list(make_cert(["evil.lan"])[2:]), "abgelaufen": list(make_cert(["rd.lan"], days=-1)[2:]),
           "beschädigt": [b"PK\x03\x04kaputt"], "nicht lesbar": [b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"]}
    for want, files in bad.items():
        r = up(*files); assert r.status_code == 400 and want in r.text, (want, r.text)
    from app.tls import _covers
    assert _covers(wild, "rd.home.x.io") and not _covers(wild, "a.rd.home.x.io") and not _covers(wild, "home.x.io") and not _covers(make_cert(["*.lan"])[0], "rd.lan")
    assert "nicht akzeptieren" in up(leaf[2], leaf[3], force="0").text and m.tls.ctx is None
    assert up(leaf[2], leaf[3], tok="x").status_code == 403
    assert up(b"a" * 300000).status_code == 413
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:  # Reihenfolge und Namen egal
        for n, d in (("../privkey1.pem", leaf[3]), ("chain1.pem", mid[2] + root[2]), ("cert1.pem", leaf[2]), ("fullchain1.pem", leaf[2] + mid[2])):
            f.writestr(n, d)
    assert up(z.getvalue()).status_code == 303
    assert m.tls.ctx and m.tls.info["days"] == 59 and not m.tls.info["trusted"]
    blob = m.db.one("SELECT value FROM meta WHERE name='tls'")["value"]
    assert b"PRIVATE" not in blob and m.box.open(blob)["chain"].count("BEGIN") == 2  # ohne Root
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as f:
        f.writestr("a", b"0" * 50_000_000)
    assert "zu gross" in up(bomb.getvalue()).text
    page = panel_text(c); assert "hochgeladene Zertifikat" in page and "PRIVATE" not in page
    assert c.post("/admin/cert/remove", data={"csrf": csrf}, headers=o).status_code == 303 and m.tls.ctx is None
    c.cookies.clear(); assert up(leaf[2], leaf[3]).status_code == 403


def test_expired_cert_falls_back(env):
    old = make_cert(["rd.lan"], days=-1)
    m.db.run("INSERT INTO meta VALUES('tls',?)", m.box.seal({"chain": old[2].decode(), "key": old[3].decode()}))
    m.tls.load()
    assert m.tls.ctx is None and "abgelaufen" in m.tls.info["error"]


def test_port_443_is_dropped(env, monkeypatch):
    monkeypatch.setenv("PUBLIC_URL", "https://RD.lan:443")
    assert m.Config().public_url == "https://rd.lan"  # so schickt es der Browser als Origin


def test_protobuf():
    from app import gateway as g
    msg = g.blob(15, g.blob(1, b"123456789") + g.blob(2, b"u" * 200) + g.blob(3, b"p" * 32))
    kind, body = g.kind_of(msg)
    assert kind == 15 and g.fields(body) == {1: b"123456789", 2: b"u" * 200, 3: b"p" * 32}
    for junk in (b"\xff", b"\x7a\xff\x01a", b"\xff" * 20, b"", b"\x0b"):
        with pytest.raises(g.Bad):
            g.kind_of(junk)
    for n in (0, 63, 64, 16383, 16384, 60000):
        async def rd():
            r = asyncio.StreamReader(); r.feed_data(g.frame(b"x" * n)); return await g.read_frame(r)
        assert len(asyncio.run(rd())) == n


def test_ambiguous_messages(net):
    """hbbs liest bei doppelten Feldern das letzte. Was hier geprüft wurde, muss auch dort gelten."""
    from app import gateway as g
    c, *_ = net
    tok = login(c, did="meinpc01")["Authorization"][7:].encode()
    m.db.run("UPDATE devices SET approved=1"); m.strict = True
    inn, ext = m.Policy("10.0.0.9", False), m.Policy("8.8.8.8", True)
    m.recent.add("ip", "8.8.8.8", 60)
    own, other, t = g.blob(1, b"meinpc01"), g.blob(1, b"999888777"), g.blob(5, tok)
    assert inn.outgoing(g.blob(8, own + t)) == g.blob(8, own)
    big = g._num(1 << 32 | 10) + bytes([9]) + b"999888777"
    for pol in (inn, ext):
        for bad in (g.blob(20, b"") + g.blob(8, other), g.blob(8, own + t) + g.blob(8, other), g.blob(23, b"") + g.blob(8, other),
                    g.blob(8, other + b"\x09meinpc01" + t), g.blob(8, own + other + t), g.blob(8, own + big + t), g.blob(20, b"") + b"\x08\x01"):
            with pytest.raises(g.Bad):
                pol.outgoing(bad)
    with pytest.raises(g.Bad):
        inn.outgoing(g.blob(8, b"\x09meinpc01" + t))  # Zahl statt Text
    peers = g.blob(23, g.blob(1, b"111") + g.blob(2, b"222") + g.blob(2, b"333"))
    assert inn.outgoing(peers) == peers


def test_ws_id_binding(env):
    c, *_ = env
    ok = m.ws_device_allowed
    assert ok("111222333", UU, b"k1", "10.0.0.5") and ok("111222333", UU, b"k1", "10.0.0.9")
    assert ok("111222333", UU, b"k2", "10.0.0.9")          # neuer Schlüssel vom selben Gerät
    assert not ok("111222333", UU, b"k3", "10.0.0.66")     # neuer Schlüssel von fremder Adresse
    assert not ok("111222333", UU2, b"k2", "10.0.0.9")     # andere uuid
    c.post("/api/sysinfo", json={"id": "444555666", "uuid": UU})
    assert not ok("444555666", UU2, b"k", "10.0.0.5") and ok("444555666", UU, b"k", "10.0.0.5")
    assert not ok("a b", UU, b"k", "10.0.0.5")


def test_client_config(env):
    c, *_ = env
    csrf, o = panel(c); key = base64.b64encode(b"k" * 32).decode()
    assert c.post("/admin/key", data={"csrf": csrf, "key": "<script>"}, headers=o).status_code == 400
    assert c.post("/admin/key", data={"csrf": csrf, "key": key + "\n"}, headers=o).status_code == 303
    code = re.search(r"<textarea[^>]*>([^<]+)<", panel_text(c))[1]
    cfg = json.loads(base64.urlsafe_b64decode(code[::-1]))
    assert cfg == {"host": "rd.lan", "relay": "rd.lan", "api": URL, "key": key}


def test_reverse_proxy(env):
    c, _, app = env
    csrf, o = panel(c)
    save = lambda v, **k: c.post("/admin/proxy", data={"csrf": csrf, "proxies": v, **k}, headers=o)
    for bad in ("kaputt", "8.8.8.8", "10.0.0.0/8", "0.0.0.0/0"):
        assert save(bad).status_code == 400, bad
    assert save("172.18.0.0/16", csrf="x").status_code == 403
    assert save("172.18.0.0/16\n10.0.0.35").status_code == 303
    assert "10.0.0.35" in panel_text(c) and m.load_proxies() == m.proxies

    def ip(peer, **h):
        m.db.run("DELETE FROM audit"); m.limiter = m.Limiter()
        x = TestClient(app, base_url=URL, client=(peer, 1))
        r = x.post("/api/login", json={"username": "a", "password": "b"}, headers={k.replace("_", "-"): v for k, v in h.items()})
        return json.loads(m.db.one("SELECT data FROM audit")["data"])["ip"] if r.status_code == 401 else r.status_code
    assert ip("172.18.0.3", x_forwarded_for="10.0.0.7") == "10.0.0.7"
    assert ip("172.18.0.3", x_forwarded_for="6.6.6.6, 10.0.0.7, 10.0.0.35") == "10.0.0.7"  # vorne gefälscht
    assert ip("172.18.0.3", x_real_ip="10.0.0.8") == "10.0.0.8"
    assert ip("172.18.0.3") == 403  # ohne Client-Adresse wäre das Internet nicht vom LAN zu unterscheiden
    assert ip("172.18.0.3", x_forwarded_for="8.8.8.8") == 404  # Internet bleibt draussen
    assert ip("172.18.0.3", x_forwarded_for="unsinn") == 403
    assert ip("10.0.0.99", x_forwarded_for="10.0.0.7") == "10.0.0.99"  # kein eingetragener Proxy
    assert save("").status_code == 303 and m.proxies == []


def test_public_url_behind_proxy(env):
    c, *_ = env
    csrf, o = panel(c)
    assert m.cfg.public_url == URL and m.cfg.bind_ip == ""
    r = c.post("/admin/login", data={"name": "x", "password": "y"}, headers={"origin": "https://rd.lan"})
    assert r.status_code == 401  # über den Proxy erreichbar, bevor er eingetragen ist
    assert c.post("/admin/proxy/check", data={"csrf": csrf}, headers=o).status_code == 400
    c.post("/admin/proxy", data={"csrf": csrf, "proxies": "10.0.0.35"}, headers=o)
    assert m.cfg.public_url == "https://rd.lan" and m.oidc.redirect_uri == "https://rd.lan/api/oidc/callback"
    for origin, want in (("https://rd.lan", 303), (URL, 303), ("https://evil", 403)):
        assert c.post("/admin/proxy", data={"csrf": csrf, "proxies": "10.0.0.35"}, headers={"origin": origin}).status_code == want
    m.cfg.fixed_port = "21443"
    assert m.cfg.public_url == URL
    assert c.get("/proxycheck/erfunden").status_code == 404
    from app import proxycheck
    proxycheck.pending["n"] = None
    assert c.get("/proxycheck/n").text == "ok" and proxycheck.pending.pop("n") == ("10.0.0.5", "10.0.0.5")


def test_totp_rfc6238():
    from app import totp
    s = base64.b32encode(b"12345678901234567890").decode()
    for t, want in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
        assert totp.code(s, t // 30) == want
    assert totp.verify(s, "287 082", 0, 59) == 1 and totp.verify(s, "287082", 1, 59) is None  # nur einmal
    assert totp.verify(s, "287082", 0, 200) is None and totp.verify(s, "", 0, 59) is None


def enable_2fa(name):
    from app import totp
    secret = totp.new_secret()
    m.db.run("UPDATE users SET totp=?,totp_step=0 WHERE name=?", m.box.seal({"secret": secret}), name)
    return lambda off=0: totp.code(secret, int(time.time() // 30) + off)


def test_2fa_login(env):
    c, *_ = env
    code = enable_2fa("alice")
    creds = {"username": "alice", "password": "korrekt-pferd-batterie", "id": "111", "uuid": UU}
    r = c.post("/api/login", json=creds).json()
    assert r["type"] == "email_check" and r["tfa_type"] == "tfa_check" and "access_token" not in r
    second = {"type": "email_code", "secret": r["secret"], "username": "alice", "id": "111", "uuid": UU}
    assert c.post("/api/login", json={**second, "tfaCode": "000000"}).status_code == 401
    assert c.post("/api/login", json={**second, "tfaCode": code(), "uuid": UU2}).status_code == 401
    good = code()
    t = c.post("/api/login", json={**second, "tfaCode": good}).json()
    assert t["type"] == "access_token" and c.get("/api/users", headers={"Authorization": "Bearer " + t["access_token"]}).status_code == 200
    assert c.post("/api/login", json={**second, "tfaCode": good}).status_code == 401  # Vorgang verbraucht
    s2 = c.post("/api/login", json=creds).json()["secret"]
    assert c.post("/api/login", json={**second, "secret": s2, "tfaCode": good}).status_code == 401  # Code verbraucht
    for _ in range(5):
        c.post("/api/login", json={**second, "secret": s2, "tfaCode": "1"})
    assert "neu beginnen" in c.post("/api/login", json={**second, "secret": s2, "tfaCode": code(1)}).text


def test_2fa_setup_and_admin(env):
    from app import totp
    c, *_ = env
    csrf, o = panel(c); r = uid("root"); url = f"/admin/user/{r}/totp"
    html = c.post(url, data={"csrf": csrf, "act": "start"}, headers=o).text
    secret = re.search(r'<code class="data">(\w+)<', html)[1]
    assert "stimmt nicht" in c.post(url, data={"csrf": csrf, "act": "confirm", "code": "1"}, headers=o).text
    assert not m.db.one("SELECT totp FROM users WHERE name='root'")["totp"]
    step = int(time.time() // 30)
    assert c.post(url, data={"csrf": csrf, "act": "confirm", "code": totp.code(secret, step)}, headers=o).text.count("<li><code>") == 10
    assert secret.encode() not in m.db.one("SELECT totp FROM users WHERE name='root'")["totp"]
    c.cookies.clear()
    d = {"name": "root", "password": "korrekt-pferd-batterie"}
    assert "2FA-Code" in c.post("/admin/login", data=d, headers=o).text
    assert c.post("/admin/login", data={**d, "code": totp.code(secret, step + 1)}, headers=o).status_code == 303


@pytest.fixture
def net(env):
    """Reverse Proxy 10.0.0.35, Internet eingeschaltet. Liefert Clients für innen und aussen."""
    c, _, app = env
    csrf, o = panel(c)
    assert c.post("/admin/internet", data={"csrf": csrf, "on": "1"}, headers=o).status_code == 400
    c.post("/admin/proxy", data={"csrf": csrf, "proxies": "10.0.0.35"}, headers=o)
    def client(ip):
        return TestClient(app, base_url=URL, client=("10.0.0.35", 1), headers={"x-forwarded-for": ip}, follow_redirects=False)
    assert client("8.8.8.8").get("/api/login-options").status_code == 404
    assert c.post("/admin/internet", data={"csrf": csrf, "on": "1"}, headers=o).status_code == 303
    return c, client, csrf, o, app


def test_internet_surface(net):
    c, client, csrf, o, app = net
    x = client("8.8.8.8"); x.cookies = c.cookies  # selbst mit gestohlener Admin-Sitzung
    assert x.get("/api/login-options").status_code == 200
    for p in ("/admin", "/admin/", "/admin/user/1", "/admin/oidc", "/healthz", "/proxycheck/x", "/", "//admin", "/static/../admin", "/api/../admin"):
        assert x.get(p).status_code in (403, 404), p
    assert x.post("/admin/internet", data={"csrf": csrf, "on": "0"}, headers=o).status_code == 404 and m.internet
    # ohne Umweg über den Proxy bleibt das Internet draussen
    assert TestClient(app, base_url=URL, client=("8.8.8.8", 1)).get("/api/login-options").status_code == 404
    assert client("10.0.0.9").get("/admin").status_code == 200  # intern über den Proxy
    c.post("/admin/internet", data={"csrf": csrf, "on": "0"}, headers=o)
    assert x.get("/api/login-options").status_code == 404


def test_internet_login_and_devices(net):
    c, client, *_ = net
    x = client("8.8.8.8")
    assert x.post("/api/sysinfo", json={"id": "555666777", "uuid": UU}).status_code == 403
    assert x.post("/api/heartbeat", json={"id": "555666777", "uuid": UU}).json() == {}
    assert not m.db.one("SELECT 1 FROM devices")
    login(x, "alice", "555666777")
    d = m.db.one("SELECT * FROM devices"); assert d["owner"] == uid("alice") and not d["approved"]
    assert x.post("/api/sysinfo", json={"id": "555666777", "uuid": UU, "hostname": "nb"}).text == "SYSINFO_UPDATED"
    root = {"username": "root", "password": "korrekt-pferd-batterie"}
    assert "zweiten Faktor" in x.post("/api/login", json=root).text
    enable_2fa("root")
    assert x.post("/api/login", json=root).json()["type"] == "email_check"
    codes = [x.post("/api/login", json={"username": "bob", "password": "x"}).status_code for _ in range(12)]
    assert codes[-1] == 429
    for i in range(12):
        client(f"9.9.9.{i}").post("/api/login", json={"username": "bob", "password": "x"})
    assert client("7.7.7.7").post("/api/login", json={"username": "bob", "password": "korrekt-pferd-batterie"}).status_code == 429
    login(c, "bob")  # intern nicht ausgesperrt


def test_ws_policy(net):
    from app import gateway as g
    c, client, *_ = net
    tok = login(c)["Authorization"][7:].encode()
    ext, inn = m.Policy("8.8.8.8", True), m.Policy("10.0.0.9", False)
    punch = lambda t: g.blob(8, g.blob(1, b"111") + g.blob(3, b"key") + (g.blob(5, t) if t else b"") + b"\x40\x01")
    for bad in (punch(b""), punch(b"falsch"), g.blob(18, g.blob(2, b"u1")), g.blob(20, b""), g.blob(23, b""), g.blob(19, g.blob(1, b"a")),
                g.blob(6, b""), g.blob(10, b""), g.blob(26, g.blob(1, b"x")), g.blob(99, b"")):
        with pytest.raises(g.Refused):
            ext.outgoing(bad)
    out = ext.outgoing(punch(tok))
    assert tok not in out and g.fields(g.kind_of(out)[1]) == {1: b"111", 3: b"key", 8: 1}
    assert ext.outgoing(g.blob(20, b"")) == g.blob(20, b"")  # Adresse jetzt bekannt
    with pytest.raises(g.Refused):
        ext.relay(g.blob(18, g.blob(2, b"u-77")))
    ext.outgoing(g.blob(18, g.blob(2, b"u-77") + g.blob(8, tok))); ext.relay(g.blob(18, g.blob(2, b"u-77")))
    ext.delivered(g.PUNCH_HOLE, {1: b"adr"}); ext.outgoing(g.blob(19, g.blob(1, b"adr") + g.blob(2, b"u-88")))
    ext.relay(g.blob(18, g.blob(2, b"u-88")))
    assert inn.outgoing(punch(b"")) and inn.relay(b"egal") is None
    for did, uuid, ok in (("999888777", UU, 0), ("111", UU2, 0), ("111", UU, 1)):
        if ok:
            ext.registering(did, uuid)
        else:
            with pytest.raises(g.Refused):
                ext.registering(did, uuid)
    m.db.run("UPDATE users SET disabled=1 WHERE name='alice'")
    with pytest.raises(g.Refused):
        ext.outgoing(punch(tok))
    with pytest.raises(g.Refused):
        ext.registering("111", UU)


def test_old_database_is_upgraded(tmp_path):
    import sqlite3
    from app.core import DB
    p = str(tmp_path / "alt.db"); con = sqlite3.connect(p)
    con.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, display TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', is_admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, pw TEXT, iss TEXT, sub TEXT, created INTEGER NOT NULL, UNIQUE(iss, sub))")
    con.execute("INSERT INTO users(name,pw,created) VALUES('p.muster','a$b',1)"); con.commit(); con.close()
    for _ in range(2):
        u = DB(p).one("SELECT * FROM users")
        assert u["name"] == "p.muster" and u["totp"] is None and u["totp_step"] == 0


def test_iphone_name_from_login(env):
    c, *_ = env
    body = {"username": "alice", "password": "korrekt-pferd-batterie", "id": "1234567890", "uuid": UU,
            "deviceInfo": {"os": "ios", "type": "client", "name": "iPhone17,1"}}
    m.db.run("INSERT INTO devices(id,uuid,approved,first_seen,last_seen,ip) VALUES('1234567890',?,1,1,1,'x')", digest(UU))
    h = {"Authorization": "Bearer " + c.post("/api/login", json=body).json()["access_token"]}
    info = lambda: json.loads(m.db.one("SELECT info FROM devices")["info"])
    assert info() == {"hostname": "iPhone17,1", "os": "ios"}
    assert c.get("/api/peers", headers=h).json()["total"] == 0  # nicht steuerbar, also kein Ziel
    assert m.db.one("SELECT last_seen FROM devices")["last_seen"] > 1
    panel(c); page = panel_text(c)
    assert "<td data-label=\"Betriebssystem\">iOS<" in page and "iPhone17,1" in page and "nur Steuerung" in page
    c.post("/api/sysinfo", json={"id": "1234567890", "uuid": UU, "hostname": "pc", "os": "windows / 11", "version": "1.5.4"})
    c.post("/api/login", json=body)
    assert info()["hostname"] == "pc"  # genauere Angaben bleiben
    c.post("/api/login", json={**body, "deviceInfo": "kaputt"})


def admin_session(c):
    c.post("/admin/login", data={"name": "root", "password": "korrekt-pferd-batterie"}, headers={"origin": URL})
    return re.search(r'name="csrf" value="([^"]+)"', panel_text(c))[1]


def test_backup_and_restore(env, tmp_path, monkeypatch):
    c, _, _ = env
    from app import backup
    (tmp_path / "cust").mkdir(); (tmp_path / "cust" / "ca.pem").write_text("CA")
    monkeypatch.setattr(backup, "CUSTOM", tmp_path / "cust"); monkeypatch.setenv("API_HOST", "rd.lan")
    tok = login(c)
    t = admin_session(c); H = {"origin": URL}; pw = "backup-passwort-1"
    post = lambda **d: c.post("/admin/backup", data={"csrf": t, "password": pw, "repeat": pw, **d}, headers=H)
    assert post(csrf="x").status_code == 403 and post(password="kurz", repeat="kurz").status_code == 400
    assert post(repeat="anders-anders-1").status_code == 400
    r = post(); assert r.status_code == 200 and r.headers["content-disposition"].endswith('.rcpbackup"')
    key = (tmp_path / "data_key").read_text()
    assert b"alice" not in r.content and key.encode() not in r.content
    with pytest.raises(backup.BackupError): backup.read(r.content, "falsch-falsch-1")
    with pytest.raises(backup.BackupError): backup.read(r.content[:-1] + b"x", pw)
    with pytest.raises(backup.BackupError): backup.read(b"irgendwas" * 20, pw)
    new = tmp_path / "neu" / "panel.db"; new.parent.mkdir(); new.write_bytes(b"alt")
    out = backup.restore(r.content, pw, new)
    assert out["secrets/data_key"].decode() == key and out["custom-cert/ca.pem"] == b"CA" and b"API_HOST=rd.lan" in out[".env"]
    d = m.DB(str(new)); assert {u["name"] for u in d.all("SELECT name FROM users")} >= {"alice", "bob", "root"}
    assert d.one("SELECT COUNT(*) c FROM tokens")["c"] == d.one("SELECT COUNT(*) c FROM sessions")["c"] == 0
    assert [p.read_bytes() for p in new.parent.glob("panel.db.vor-*")] == [b"alt"]
    assert panel_text(c).count("Backup gestartet") == 1
    assert c.post("/api/currentUser", headers=tok, json={}).status_code == 200


def test_log_download(env):
    c, _, _ = env
    m.db.log("alarm", "=1+1", {"info": "a;b"})
    assert c.post("/admin/log", data={"csrf": "x"}, headers={"origin": URL}).status_code == 403
    t = admin_session(c); r = c.post("/admin/log", data={"csrf": t}, headers={"origin": URL})
    text = r.content.decode("utf-8-sig"); assert r.content.startswith(b"\xef\xbb\xbf") and "attachment" in r.headers["content-disposition"]
    import csv, io
    rows = list(csv.reader(io.StringIO(text), delimiter=";"))
    assert rows[0][:4] == ["Zeit", "Art", "Gerät", "Details"] and ["Alarm", "'=1+1", "Info: a;b"] in [x[1:4] for x in rows]
    assert all(cell[:1] not in "=+-@" for x in rows for cell in x if cell)


def test_host_jobs(env, tmp_path, monkeypatch):
    c, _, _ = env
    from app import hostjobs, notify
    a, b = tmp_path / "in", tmp_path / "out"; a.mkdir(); (b / "backups").mkdir(parents=True)
    monkeypatch.setattr(hostjobs, "INBOX", a); monkeypatch.setattr(hostjobs, "OUTBOX", b)
    t = admin_session(c); H = {"origin": URL}
    go = lambda job, tok=t: c.post("/admin/job/" + job, data={"csrf": tok}, headers=H).status_code
    assert "install-service.sh" in c.get("/admin/backup").text and go("update") == 400 and not list(a.iterdir())
    (b / "enabled").write_text("update backup\n")
    assert "Jetzt aktualisieren" in c.get("/admin/backup").text and go("update", "x") == 403 and go("rm") == 404 and not list(a.iterdir())
    assert go("restore") == 404 and go("delete") == 404
    for job in ("update", "backup"):
        assert go(job) == 303 and (a / job).read_bytes() == b""
        assert 'http-equiv="refresh"' in c.get("/admin/backup").text
        (a / job).unlink()
    (b / "update.status").write_text(f"state=failed\nstarted={now()}\nfinished={now()}\n"); (b / "update.log").write_text("<b>kaputt</b>")
    p = c.get("/admin/backup").text; assert "Letztes Update fehlgeschlagen" in p and "&lt;b&gt;kaputt" in p
    (b / "update.status").write_text("state=running\nstarted=1000\n"); assert not hostjobs.status("update")["busy"]
    # Versionsprüfung und RustDesk-Update
    assert "noch nicht mit GitHub verbunden" in p and "RustDesk-Server aktualisieren" not in p and go("check") == 303 and (a / "check").exists()
    (a / "check").unlink(); (b / "rustdesk-managed").write_text("ja\n")
    (b / "release").write_text("version=1.6<b>\ncommit=abc\nrunning=def\ntime=1000\n")
    p = c.get("/admin/backup").text; assert "Neue Version verfügbar" in p and "1.6b" in p and "RustDesk-Server aktualisieren" in p
    (b / "release").write_text("version=1.6\ncommit=abc\nrunning=abc\ntime=1000\n"); assert "neuste Version auf GitHub" in c.get("/admin/backup").text
    sr = lambda t: ((b / "rustdesk").write_text(t), c.get("/admin/backup").text)[1]
    p = sr("installed=1.1.15\nlatest=1.1.16<i>\nnew=1\ntime=1000\n"); assert "Neue Version verfügbar.</strong>" in p and "1.1.15" in p and "1.1.16i" in p
    assert "Der RustDesk-Server ist aktuell" in sr("installed=1.1.16\nlatest=1.1.16\nnew=0\ntime=1000\n")
    assert "Neues Image derselben Version" in sr("installed=1.1.16\nlatest=1.1.16\nnew=1\ntime=1000\n")
    p = sr("installed=1.1.16\nlatest=\nnew=\ntime=1000\n"); assert "nicht erreichbar" in p and "unbekannt" in p and "ist aktuell" not in p
    assert go("rustdesk") == 303 and (a / "rustdesk").exists(); (a / "rustdesk").unlink()
    # Linux und alles zusammen
    (b / "system").write_text("system=Debian <b>13.3\npending=5\nsecurity=2\nheld=1\nreboot=1\ntime=1000\n")
    p = c.get("/admin/backup").text; assert "Offene Updates:</strong> 5" in p and "Zurückgehalten" in p and "neu gestartet werden" in p and "Debian b13.3" in p
    (b / "system").write_text("system=Debian\npending=0\nsecurity=0\nheld=0\nreboot=0\ntime=1000\n")
    p = c.get("/admin/backup").text; assert "Linux ist aktuell" in p and "neu gestartet werden" not in p
    for job in ("system", "all"):
        assert go(job) == 303 and (a / job).exists() and "/admin/job/" + job not in c.get("/admin/backup").text
        assert go("update") == 303 and not (a / "update").exists(); (a / job).unlink()  # immer nur eines
    (b / "system.status").write_text(f"state=ok\nstarted={now()}\nfinished={now()}\n")
    p = c.get("/admin/backup").text; assert "/admin/job/all" not in p and "/admin/job/system" not in p and "5 Minuten" in p
    (b / "system.status").unlink()
    # Backups des Dienstes
    name = "control-panel-2026-12-31-0300.rcpbackup"
    (b / "backups" / name).write_bytes(b"geheim"); (b / "backups" / "x.txt").write_text("nein"); (b / "enabled2").write_text("x")
    assert name in c.get("/admin/backup").text and "x.txt" not in c.get("/admin/backup").text
    assert c.get("/admin/backup/" + name).content == b"geheim"
    for bad in ("x.txt", "..%2fenabled2", "../enabled2", "control-panel-1.rcpbackup"):
        assert c.get("/admin/backup/" + bad).status_code == 404, bad
    # Zeitplan
    from datetime import datetime
    day = datetime(2027, 1, 3, 4, 0)  # Sonntag
    for every, hour, last, want in (("off", 3, "", 0), ("daily", 3, "", 1), ("daily", 5, "", 0), ("daily", 3, "2027-01-03", 0), ("weekly", 3, "", 1)):
        assert notify.backup_due({"every": every, "hour": hour}, day, last) == bool(want)
    assert not notify.backup_due({"every": "weekly", "hour": 3}, datetime(2027, 1, 4, 4, 0), "")
    assert c.post("/admin/plan", data={"csrf": t, "every": "daily", "hour": "0", "mail": "1"}, headers=H).status_code == 303
    notify.run_plan(); assert (a / "backup").exists(); (a / "backup").unlink()
    notify.run_plan(); assert not (a / "backup").exists()  # höchstens einmal pro Tag
    # Fertiges Backup geht einmal in den Postausgang
    m.db.set("mail", m.box.seal({"to": "a@b.ch"}))
    (b / "backup.status").write_text(f"state=ok\nstarted={now()}\nfinished={now()}\n")
    notify.watch_jobs(); notify.watch_jobs()
    assert [r["file"] for r in m.db.all("SELECT file FROM outbox WHERE file<>''")] == [name]
    c.cookies.clear(); assert c.get("/admin/backup/" + name).status_code == 303


def test_manage_backups(env, tmp_path, monkeypatch):
    import io, zipfile
    c, _, _ = env
    from app import hostjobs
    a, b = tmp_path / "in", tmp_path / "out"; a.mkdir(); (b / "backups").mkdir(parents=True)
    monkeypatch.setattr(hostjobs, "INBOX", a); monkeypatch.setattr(hostjobs, "OUTBOX", b)
    n = [f"control-panel-2026-12-{d}-030000.rcpbackup" for d in (29, 30, 31)]
    for x in n: (b / "backups" / x).write_bytes(x.encode())
    t = admin_session(c); go = lambda **d: post(c, "/admin/backups", **{"csrf": t, **d})
    assert go(act="delete", name=n[0]).status_code == 400  # kein Dienst
    (b / "enabled").write_text("ja")
    p = c.get("/admin/backup").text; assert p.count('type="checkbox" name="name"') == 3 and p.count("Herunterladen</a>") == 3
    assert go(csrf="x", act="delete", name=n[0], sure="1").status_code == 403 and go(act="delete").status_code == 400
    assert go(act="delete", name="../../etc/passwd", sure="1").status_code == 400 and go(act="x", name=n[0]).status_code == 400
    # Herunterladen
    assert go(act="download", name=n[0]).headers["location"] == "/admin/backup/" + n[0]
    z = zipfile.ZipFile(io.BytesIO(go(act="download", name=n[:2]).content)); assert z.testzip() is None and z.namelist() == n[:2] and z.read(n[1]) == n[1].encode()
    # Löschen erst nach Rückfrage
    r = go(act="delete", name=n[:2]); assert "Backups löschen?" in r.text and n[1] in r.text and not list(a.iterdir())
    assert go(act="delete", name=n[:2] + ["x\ny"], sure="1").status_code == 303 and (a / "delete").read_text() == f"{n[0]}\n{n[1]}\n"
    assert go(act="delete", name=n[2], sure="1").status_code == 409; (a / "delete").unlink()
    # Versionen zurücksetzen: nur, wenn sie beim Backup festgehalten wurden
    (a / "restore").unlink(missing_ok=True); assert "keine Versionen bekannt" in go(restore=n[1]).text
    assert go(restore=n[1], sure="1", old="korrekt-pferd-batterie", versions="1").status_code == 400 and not (a / "restore").exists()
    (b / "backups" / (n[1] + ".versionen")).write_text(f"panel=1.11<b>\ncommit={'a' * 40}\nrustdesk=1.1.16\ndigest=sha256:{'b' * 64}\nsystem=Debian GNU/Linux 13.3\n")
    p = c.get("/admin/backup").text; assert "Control Panel 1.11b" in p and "RustDesk 1.1.16" in p and "GNU/Linux 13.3" in p and p.count('type="checkbox" name="name"') == 3
    r = go(restore=n[1]).text; assert 'name="versions"' in r and "Sicherheitslücken" in r
    assert go(restore=n[1], sure="1", old="korrekt-pferd-batterie", versions="1").status_code == 303 and (a / "restore").read_text() == n[1] + "\nversionen\n"
    (a / "restore").unlink()
    # Wiederherstellen nur mit eigenem Passwort
    assert "Diesen Stand wiederherstellen?" in go(restore=n[2]).text and go(restore=n[2], sure="1", old="falsch").status_code == 403 and not list(a.iterdir())
    assert go(restore=n[2], sure="1", old="korrekt-pferd-batterie").status_code == 303 and (a / "restore").read_text() == n[2] + "\n"
    assert not hostjobs.request("delete", ["a/b"]) and not hostjobs.request("x")
    c.cookies.clear(); assert go(act="download", name=n[0]).status_code == 403


def test_service_does_not_respond(env, tmp_path, monkeypatch):
    import os
    from app import hostjobs, notify
    a, b = tmp_path / "in", tmp_path / "out"; a.mkdir(); b.mkdir(); (b / "enabled").write_text("ja")
    monkeypatch.setattr(hostjobs, "INBOX", a); monkeypatch.setattr(hostjobs, "OUTBOX", b)
    c, _, _ = env; admin_session(c)
    old = lambda s: os.utime(a / "restore", (time.time() - s,) * 2); state = lambda: hostjobs.status("restore")["state"]
    hostjobs.request("restore", ["control-panel-2026-12-31-030000.rcpbackup"]); assert state() == "waiting"
    old(200); assert state() == "stuck" and "reagiert nicht" in c.get("/admin/backup").text
    (b / "update.status").write_text(f"state=running\nstarted={now()}\n"); old(900); notify.watch_jobs()
    assert state() == "waiting" and (a / "restore").exists()  # wartet zu Recht auf das Update
    (b / "update.status").write_text(f"state=ok\nstarted={now()}\nfinished={now()}\n"); notify.watch_jobs()
    assert not (a / "restore").exists() and "reagiert nicht" in c.get("/admin/protokoll").text


def test_sign_out_everywhere(env):
    from app import gateway as g
    c, _, _ = env
    t = admin_session(c); a = login(c); device("900")
    m.db.run("INSERT INTO conns(device,conn,ip,peer,type,started) VALUES('900',5,'x','111',0,?),('900',6,'x','999',0,?)", now(), now())
    punch = lambda tok: g.blob(8, g.blob(1, b"900") + (g.blob(5, tok) if tok else b""))
    tok = a["Authorization"][7:].encode(); pol = m.Policy("10.0.0.9", False); pol.outgoing(punch(tok))
    r = post(c, "/admin/action", csrf=t, act="revoke", target=uid("alice")); assert r.status_code == 303
    assert "Überall abgemeldet." in c.get(r.headers["location"]).text
    for path in ("/api/currentUser", "/api/ab/personal", "/api/ab/settings"):
        assert c.post(path, headers=a, json={}).status_code == 401, path  # darauf meldet sich der Client ab
    assert c.get("/api/peers", headers=a).status_code == 401
    with pytest.raises(g.Refused) as e: pol.outgoing(punch(tok))
    assert "abgemeldet".encode() in e.value.reply
    pol.outgoing(punch(b""))  # ohne Anmeldung bleibt intern alles wie beim freien Server
    beat = c.post("/api/heartbeat", json={"id": "900", "uuid": UU, "conns": [5, 6]}).json(); assert beat == {"disconnect": [5]}


def test_device_columns_and_name(env):
    c, _, _ = env
    login(c); admin_session(c); p = panel_text(c)
    head = re.findall(r"<th>(.*?)</th>", c.get("/admin").text.split('id="geraete"')[1].split("</thead>")[0])
    assert head[:7] == ["ID", "Name", "Betriebssystem", "Besitzer", "IP", "Status", "Zuletzt online"]
    assert "RustDesk Control Panel" in p and "style=" not in p
    for i in re.findall(r'href="(?:/admin/\w+)?#(\w+)"', p): assert f'id="{i}"' in p


def post(c, path, **data):
    return c.post(path, data=data, headers={"origin": URL})


def test_way_back(env):
    c, _, _ = env; t = admin_session(c)
    def back(path, ref, method="POST"):
        h = {"origin": URL, "referer": ref}
        r = c.post(path, data={"csrf": t, "act": "test"}, headers=h) if method == "POST" else c.get(path, headers=h)
        assert r.status_code >= 400, r.status_code
        return re.search(r'<a href="([^"]*)">Zurück</a>', r.text)[1]
    assert back("/admin/mail", URL + "/admin/mail") == "/admin/mail"
    assert back("/admin/mail", URL + "/admin/user/3?x=1") == "/admin/user/3"
    for ref in ("", "https://boese.example/admin/mail", URL + "//boese.example", URL + "/sprache/en", "https://[", 'x"><script>'):
        assert back("/admin/mail", ref) == "/admin"
    assert back("/admin/gibtesnicht", URL + "/admin/gibtesnicht", "GET") == "/admin"  # nie auf sich selbst
    for path in Path("app/templates").glob("*.html"):  # fremde Seiten immer in einem neuen Tab
        for link in re.findall(r'<a [^>]*href="https?://[^>]*>', path.read_text("utf-8")):
            assert 'target="_blank"' in link and "noopener" in link, (path, link)


def device(did, owner=None, approved=1, group=None):
    m.db.run("INSERT INTO devices(id,uuid,approved,owner,group_id,first_seen,last_seen,ip,info) VALUES(?,?,?,?,?,1,?,'10.0.0.7','{\"os\":\"windows / Windows 11\"}')",
             did, digest(UU), approved, uid(owner) if owner else None, group, now())


def test_groups_and_rights(env):
    from app import gateway as g
    c, _, _ = env
    t = admin_session(c); alice, bob, root = login(c), login(c, "bob", "222", UU2), login(c, "root", "333", UU2)
    assert post(c, "/admin/group", csrf=t, act="add", name="Büro").status_code == 303
    assert post(c, "/admin/group", csrf=t, act="add", name="büro").status_code == 400
    gid = m.db.one("SELECT id FROM device_groups")["id"]
    device("900"); device("901", "bob"); device("902", approved=0)
    assert post(c, "/admin/device/900", csrf=t, group=gid, owner=0).status_code == 303
    assert post(c, "/admin/device/900", csrf=t, group=99, owner=0).status_code == 400
    assert post(c, "/admin/group", csrf=t, act="join", id=gid, pick=[uid("alice"), 999, "x"]).status_code == 303
    seen = lambda h: [p["id"] for p in c.get("/api/peers", headers=h).json()["data"]]
    assert seen(alice) == ["900"] and seen(bob) == ["901"] and seen(root) == ["900", "901"]
    assert c.get("/api/peers", headers=alice).json()["data"][0]["device_group_name"] == "Büro"
    assert c.get("/api/device-group/accessible", headers=alice).json()["data"] == [{"name": "Büro"}]
    assert c.get("/api/device-group/accessible", headers=bob).json()["total"] == 0
    assert [u["name"] for u in c.get("/api/users", headers=alice).json()["data"]] == ["alice"]
    # Rechte erzwingen: gilt auch intern, für Verbindung und Relay
    tok = lambda h: h["Authorization"][7:].encode()
    punch = lambda did, h: g.blob(8, g.blob(1, did) + (g.blob(5, tok(h)) if h else b""))
    relay = lambda did, h: g.blob(18, g.blob(1, did) + g.blob(2, b"u") + g.blob(8, tok(h)))
    pol = m.Policy("10.0.0.9", False); pol.outgoing(punch(b"901", None))
    assert post(c, "/admin/group", csrf=t, act="strict", on="1").status_code == 303 and m.strict
    for msg in (punch(b"900", alice), punch(b"901", bob), punch(b"901", root), relay(b"900", alice)):
        assert tok(alice) not in pol.outgoing(msg)
    for msg in (punch(b"901", alice), punch(b"900", bob), punch(b"900", None), punch(b"902", root), punch(b"555", root), relay(b"901", alice), g.blob(8, g.blob(5, tok(alice)))):
        with pytest.raises(g.Refused) as e: pol.outgoing(msg)
        assert g.kind_of(e.value.reply)[0] == (19 if msg[0] == 146 else 11)
    pol.outgoing(g.blob(23, b""))  # Online-Abfrage bleibt intern frei
    m.create_app(); assert m.strict  # übersteht einen Neustart
    m.db.run("DELETE FROM device_groups"); assert m.db.one("SELECT group_id FROM devices WHERE id='900'")["group_id"] is None


def test_shared_books(env):
    c, _, _ = env
    t = admin_session(c); a, b, r = login(c), login(c, "bob", "222", UU2), login(c, "root", "333", UU2)
    for bad in ("My address book", "", "  "):
        assert post(c, "/admin/book", csrf=t, act="add", name=bad).status_code == 400
    assert post(c, "/admin/book", csrf=t, act="add", name="Kunden", note="n").status_code == 303
    guid = m.db.one("SELECT guid FROM books WHERE name='Kunden'")["guid"]
    share = lambda **k: post(c, "/admin/book", csrf=t, act="rules", guid=guid, **k).status_code
    grant = lambda who, rule: post(c, "/admin/book", csrf=t, act="grant", guid=guid, who=who, rule=rule).status_code
    shared = lambda h: c.post("/api/ab/shared/profiles", headers=h).json()["data"]
    add = lambda h: c.post(f"/api/ab/peer/add/{guid}", headers=h, json={"id": "77", "alias": "x"}).status_code
    read = lambda h: c.post(f"/api/ab/peers?ab={guid}", headers=h)
    assert shared(a) == [] and add(a) == 403 and read(a).status_code == 403 and shared(r)[0]["rule"] == 3
    assert share(**{f"u{uid('alice')}": 2}) == 303 and shared(a) == []  # rules ändert nur Vorhandenes
    assert grant(f"u{uid('alice')}", 2) == grant(f"u{uid('bob')}", 1) == 303
    assert shared(a)[0] | {"guid": 0} == {"guid": 0, "name": "Kunden", "owner": "", "note": "n", "rule": 2, "info": {}}
    assert add(a) == 200 and read(b).json()["data"][0]["alias"] == "x" and add(b) == 403
    assert c.request("DELETE", f"/api/ab/peer/{guid}", headers=b, json=["77"]).status_code == 403
    assert c.post(f"/api/ab/tag/add/{guid}", headers=b, json={"name": "t", "color": 1}).status_code == 403
    mine = c.post("/api/ab/personal", headers=a).json()["guid"]
    assert c.post(f"/api/ab/peers?ab={mine}", headers=r).status_code == 403  # eigenes bleibt privat, auch vor Admins
    assert post(c, "/admin/book", csrf=t, act="del", guid=mine).status_code == 404 and m.db.one("SELECT 1 FROM books WHERE guid=?", mine)
    assert share(**{f"u{uid('alice')}": 0}) == 303 and read(a).status_code == 403 and read(b).status_code == 200
    post(c, "/admin/book", csrf=t, act="del", guid=guid); assert not m.db.one("SELECT 1 FROM ab_peers")


def test_book_groups(env):
    c, _, _ = env
    t = admin_session(c); a = login(c)
    for n in ("Support", "Büro"): post(c, "/admin/group", csrf=t, act="add", name=n)
    g1, g2 = [x["id"] for x in m.db.all("SELECT id FROM device_groups ORDER BY id")]
    guid = post(c, "/admin/book", csrf=t, act="add", name="Kunden").headers["location"].rsplit("/", 1)[1]
    grant = lambda who, rule: post(c, "/admin/book", csrf=t, act="grant", guid=guid, who=who, rule=rule).status_code
    rule = lambda: ([b["rule"] for b in c.post("/api/ab/shared/profiles", headers=a).json()["data"]] or [0])[0]
    member = lambda act, g: post(c, "/admin/group", csrf=t, act=act, id=g, pick=uid("alice")).status_code
    for bad in (("", 1), ("g1 OR 1", 1), ("x1", 1), (f"g{g1}", 0), (f"g{g1}", 4), ("g999", 1), ("u999", 1)): assert grant(*bad) == 400, bad
    assert grant(f"g{g1}", 1) == grant(f"g{g2}", 2) == 303 and rule() == 0
    assert member("join", g1) == 303 and rule() == 1
    assert member("join", g2) == 303 and rule() == 2  # das höchste gilt
    assert grant(f"u{uid('alice')}", 3) == 303 and rule() == 3
    assert "Support" in c.get("/admin/adressbuecher").text and "Wer hat dadurch Zugriff?</span> (2)" in c.get(f"/admin/book/{guid}").text
    u = c.get(f"/admin/user/{uid('alice')}").text; assert "Kunden</a>" in u and "Voller Zugriff" in u and u.count(" checked") == 2
    post(c, "/admin/book", csrf=t, act="rules", guid=guid, **{f"u{uid('alice')}": 0}); assert rule() == 2
    assert member("leave", g2) == 303 and rule() == 1
    assert post(c, "/admin/group", csrf=t, act="del", id=g1).status_code == 303 and rule() == 0
    assert post(c, f"/admin/user/{uid('alice')}/groups", csrf=t, group=[g2, 999]).status_code == 303 and rule() == 2
    assert post(c, f"/admin/user/{uid('alice')}/groups", csrf=t).status_code == 303 and rule() == 0
    # Geräte rein und raus, Suche ab vielen Einträgen
    for i in range(70): device(f"7{i:03}")
    p = c.get(f"/admin/group/{g2}").text; assert p.count('name="pick" value="7') == 49 and "Weitere Treffer" in p
    assert c.get(f"/admin/group/{g2}?geraet=7069").text.count('name="pick" value="7') == 1
    post(c, "/admin/group", csrf=t, act="dev_in", id=g2, pick=["7001", "7002", "weg"]); assert "(2)" in c.get(f"/admin/group/{g2}").text
    post(c, "/admin/group", csrf=t, act="dev_out", id=g2, pick="7001"); assert m.db.one("SELECT COUNT(*) c FROM devices WHERE group_id IS NOT NULL")["c"] == 1
    for path in ("/admin/group/999", "/admin/group/" + "9" * 40, "/admin/group/x", "/admin/book/weg"): assert c.get(path).status_code == 404, path
    assert post(c, "/admin/group", csrf=t, act="weg", id=g2).status_code == 400 and post(c, "/admin/book", csrf=t, act="weg", guid=guid).status_code == 400
    m.db.run("INSERT INTO users(name,created) VALUES('<b>x',1)"); assert "<b>x" not in c.get(f"/admin/group/{g2}").text + c.get(f"/admin/book/{guid}").text
    c.cookies.clear()
    for path in (f"/admin/group/{g2}", f"/admin/book/{guid}"): assert c.get(path).status_code == 303


def test_sessions(env):
    c, _, _ = env
    t = admin_session(c); device("900"); login(c)
    aud = lambda **k: c.post("/api/audit/conn", json={"id": "900", "uuid": UU, "conn_id": 5, "nonce": str(time.time_ns()), **k}).status_code
    beat = lambda *conns: c.post("/api/heartbeat", json={"id": "900", "uuid": UU, "conns": list(conns)}).json()
    assert aud(action="new", ip="10.0.0.9") == 200 and "niemand verbunden" in c.get("/admin").text  # noch nicht angenommen
    assert aud(peer=["111", "<b>Alice"], type=0) == 200
    p = c.get("/admin").text; assert "<b>Alice" not in p and "Fernsteuerung" in p and "alice 111" in p
    n = m.db.one("SELECT n FROM conns")["n"]
    assert post(c, "/admin/disconnect", csrf="x", n=n).status_code == 403 and beat(5) == {}
    assert post(c, "/admin/disconnect", csrf=t, n=n).status_code == 303
    assert beat(5) == {"disconnect": [5]} and beat(5) == {}
    m.db.run("UPDATE conns SET started=started-60"); beat()
    assert m.db.one("SELECT ended FROM conns")["ended"] and "&lt;b&gt;Alice" in c.get("/admin").text
    aud(action="new", ip="x"); aud(action="close"); assert not m.db.one("SELECT 1 FROM conns WHERE ended IS NULL")
    for bad in ("x", None, [1], 2**70):
        assert c.post("/api/audit/conn", json={"id": "900", "uuid": UU, "conn_id": bad, "action": "new"}).status_code in (200, 400)
    aud(peer=[1, 2], type="x"); aud(peer="x"); beat("a", None, 5)
    c.post("/api/heartbeat", json={"id": "900", "uuid": UU, "conns": "kaputt"})
    assert c.post("/api/audit/evil", json={"id": "900", "uuid": UU}).status_code == 404


def test_search(env):
    c, _, _ = env
    admin_session(c); device("900"); device("901", "bob", 0)
    ids = lambda q: re.findall(r'class="id">(\d+)<', c.get("/admin?" + q).text.split('id="sitzungen"')[0])
    assert ids("q=BOB") == ["901"] and ids("status=neu") == ["901"] and ids("q=windows") == ["901", "900"] and ids("gruppe=5") == []
    assert ids("q=%25") == [] and c.get("/admin?gruppe=%27;x&status=<b>").status_code == 200
    for i in range(130): m.db.log("alarm", "", {"info": f"Meldung {i} 100%"})
    m.db.log("file", "900", {"path": "C:/a_b"})
    page = lambda q: c.get("/admin/protokoll?" + q).text
    assert "Meldung 129" in page("") and "Meldung 5 " not in page("") and "Meldung 5 " in page("seite=2")
    assert "a_b" in page("q=a_b") and "Meldung" not in page("q=a_b") and "Meldung" not in page("art=file") and "Keine Einträge" in page("q=a%25b")
    assert "Keine Einträge" in page("bis=2020-01-01") and "Meldung" in page("von=2020-01-01") and page("von=x&seite=999999999&art='")
    r = post(c, "/admin/log", csrf=re.search(r'name="csrf" value="([^"]+)"', page(""))[1], art="file")
    assert b"a_b" in r.content and b"Meldung" not in r.content


def test_account_page(net):
    from app import totp
    c, client, csrf, o, app = net
    a = client("10.0.0.50"); pw = "korrekt-pferd-batterie"
    tok = lambda: re.search(r'name="csrf" value="([^"]+)"', a.get("/konto").text)[1]
    assert "Anmelden" in a.get("/konto").text and post(a, "/konto", act="revoke").status_code == 403
    assert post(a, "/konto/login", name="alice", password=pw).headers["location"] == "/konto"
    login(c); assert "111" in a.get("/konto").text
    other = m.db.run("INSERT INTO tokens VALUES('h',?,'9',?)", uid("bob"), now() + 99).lastrowid
    post(a, "/konto", csrf=tok(), act="revoke", n=other); assert m.db.one("SELECT 1 FROM tokens WHERE hash='h'")  # fremdes Gerät
    post(a, "/konto", csrf=tok(), act="revoke", n=m.db.one("SELECT rowid n FROM tokens WHERE device='111'")["n"])
    assert not m.db.one("SELECT 1 FROM tokens WHERE device='111'")
    # 2FA nur mit Passwort
    assert post(a, "/konto", csrf=tok(), act="start", old="falsch").status_code == 403
    secret = re.search(r'<code class="data">(\w+)<', post(a, "/konto", csrf=tok(), act="start", old=pw).text)[1]
    step = int(time.time() // 30)
    codes = re.findall(r"<li><code>([\w-]+)<", post(a, "/konto", csrf=tok(), act="confirm", code=totp.code(secret, step)).text)
    assert len(set(codes)) == 10 and not any(x.encode() in str([tuple(r) for r in m.db.all("SELECT * FROM recovery")]).encode() for x in codes)
    a.cookies.clear()
    log = lambda code: post(a, "/konto/login", name="alice", password=pw, code=code).status_code
    assert log("") == 401 and log("AAAA-AAAA-AAAA") == 401
    assert log(codes[0].lower()) == 303 and "9" in re.search(r"codes:</span> (\d+)|codes:.*?(\d+)", a.get("/konto").text)[0]
    a.cookies.clear(); assert log(codes[0]) == 401  # nur einmal
    assert log(codes[1]) == 303
    # Passwort ändern
    assert post(a, "/konto", csrf=tok(), act="password", old=pw, password="neu-neu-neu-neu", repeat="anders-anders").status_code == 400
    assert post(a, "/konto", csrf=tok(), act="password", old=pw, password="neu-neu-neu-neu", repeat="neu-neu-neu-neu").status_code == 200
    assert post(a, "/konto", csrf=tok(), act="off", old="neu-neu-neu-neu").status_code == 303 and not m.db.one("SELECT 1 FROM recovery")
    # Von aussen erst nach Freigabe, die Verwaltung nie
    x = client("8.8.8.8"); assert x.get("/konto").status_code == 404
    assert post(c, "/admin/internet", csrf=csrf, account="1").status_code == 303 and m.internet
    assert x.get("/konto").status_code == 200 and x.get("/sprache/en").headers["location"] == "/konto"
    x.cookies = c.cookies; assert x.get("/konto").status_code == 200 and x.get("/admin").status_code == 404 and x.get("/kontox").status_code == 404
    assert post(x, "/konto/login", name="root", password=pw).status_code == 403  # Admin ohne 2FA


def test_user_approves_own_device(net):
    c, client, csrf, o, app = net
    a = client("10.0.0.50"); login(c); login(c, "bob", "222", "eine-andere-uuid")
    page = lambda: a.get("/konto").text
    ok = lambda did: m.db.one("SELECT approved FROM devices WHERE id=?", did)["approved"]
    post(a, "/konto/login", name="alice", password="korrekt-pferd-batterie")
    tok = re.search(r'name="csrf" value="([^"]+)"', page())[1]
    go = lambda did, t=tok: post(a, "/konto", csrf=t, act="approve", target=did).status_code
    assert "wartet auf Freigabe" in page() and 'value="222"' not in page() and not ok("111")
    head = login(c); assert c.get("/api/peers", headers=head).json()["total"] == 0
    # Fremde, herrenlose, unbekannte Geräte und falsche Sitzung
    device("333"); m.db.run("UPDATE devices SET approved=0 WHERE id='333'")
    assert go("222") == go("333") == go("999") == go("") == go("111", "falsch") == 403 and not ok("222") and not ok("333")
    # Doppelt verwendete ID: nur der Admin
    m.db.run("UPDATE devices SET mismatches=1 WHERE id='111'"); assert go("111") == 403 and "doppelt verwendet" in page()
    m.db.run("UPDATE devices SET mismatches=0 WHERE id='111'"); m.db.run("INSERT INTO gateway VALUES('111','andere','pk','10.0.0.9',1)")
    assert go("111") == 403 and not ok("111"); m.db.run("DELETE FROM gateway")
    assert go("111") == 303 and ok("111") and not ok("222") and "freigegeben" in page()
    assert [p["id"] for p in c.get("/api/peers", headers=head).json()["data"]] == ["111"]
    assert '"alice"' in m.db.one("SELECT data FROM audit WHERE data LIKE '%approve%'")["data"]
    assert go("111") == 403  # schon freigegeben


def test_account_shows_only_own_sessions(net):
    c, client, csrf, o, app = net
    for did, who in (("111", "alice"), ("222", "bob"), ("333", "bob"), ("444", None)): device(did, who)
    for n, (dev, peer) in enumerate((("111", "222"), ("222", "111"), ("222", "333"), ("444", "555"))):
        m.db.run("INSERT INTO conns(device,conn,ip,peer,peer_name,type,started) VALUES(?,?,'x',?,'name-'||?,0,?)", dev, n, peer, peer, now())
    def rows(name):
        a = client("10.0.0.50"); post(a, "/konto/login", name=name, password="korrekt-pferd-batterie")
        part = a.get("/konto").text.split('id="sitzungen"')[1].split("</section>")[0]
        return re.findall(r'Gesteuertes Gerät"> <strong>(\d+)<', part), part
    ids, part = rows("alice"); assert ids == ["111", "222"] and "333" not in part and "444" not in part
    assert rows("bob")[0] == ["111", "222", "222"]
    m.db.run("UPDATE conns SET ended=1"); assert "niemand verbunden" in rows("alice")[1]


def test_user_manages_own_devices(net):
    c, client, csrf, o, app = net
    a = client("10.0.0.50"); head = login(c); login(c, "bob", "222", "eine-andere-uuid")
    post(a, "/konto/login", name="alice", password="korrekt-pferd-batterie")
    tok = re.search(r'name="csrf" value="([^"]+)"', a.get("/konto").text)[1]
    go = lambda did, act, t=tok, **k: post(a, "/konto/geraet/" + did, csrf=t, act=act, **k).status_code
    dev = lambda did: m.db.one("SELECT * FROM devices WHERE id=?", did)
    mine, other = (m.db.run("INSERT INTO device_groups(name) VALUES(?)", n).lastrowid for n in ("Meine", "Fremde"))
    m.db.run("INSERT INTO group_users VALUES(?,?)", mine, uid("alice")); m.db.run("INSERT INTO group_users VALUES(?,?)", other, uid("bob"))
    # Gruppen: nur eigene Geräte, nur mit Mitgliedschaft
    p = a.get("/konto/geraet/111").text; assert "Meine" in p and "Fremde" not in p and a.get("/konto/geraet/222").status_code == 404
    assert go("111", "group", group=other) == go("111", "group", group=999) == go("111", "group", "falsch", group=mine) == 403 and dev("111")["group_id"] is None
    assert go("222", "group", group=mine) == go("222", "remove") == 404 and dev("222")["group_id"] is None
    assert go("111", "group", group=mine) == 303 and dev("111")["group_id"] == mine and "Meine" in a.get("/konto").text
    assert go("111", "group", group=0) == 303 and dev("111")["group_id"] is None
    m.db.run("UPDATE devices SET group_id=? WHERE id='111'", other)  # vom Admin so festgelegt
    assert "Admin festgelegt" in a.get("/konto/geraet/111").text and go("111", "group", group=0) == 403 and dev("111")["group_id"] == other
    # Sitzungen: nur eigene
    m.db.run("UPDATE devices SET approved=1"); device("333", "bob")
    ns = [m.db.run("INSERT INTO conns(device,conn,ip,peer,type,started) VALUES(?,?,'x',?,0,?)", d, i, q, now()).lastrowid
          for i, (d, q) in enumerate((("111", "222"), ("222", "111"), ("222", "333")))]
    for n in ns + [999]: assert post(a, "/konto", csrf=tok, act="cut", n=n).status_code == 303
    assert m.cut == {"111": {0}, "222": {1}}
    assert c.post("/api/heartbeat", json={"id": "111", "uuid": UU, "conns": [0]}).json() == {"disconnect": [0]}
    # Entfernen: bei doppelter ID nur der Admin, sonst liesse sich dessen Prüfung umgehen
    m.db.run("UPDATE devices SET mismatches=1 WHERE id='111'"); assert go("111", "remove") == 403 and dev("111")
    m.db.run("UPDATE devices SET mismatches=0 WHERE id='111'"); assert go("111", "x") == 400
    assert go("111", "remove") == 303 and not dev("111") and dev("222") and c.post("/api/currentUser", headers=head, json={}).status_code == 401
    login(c); assert not dev("111")["approved"] and dev("111")["group_id"] is None
    a.cookies.clear(); assert a.get("/konto/geraet/111").headers["location"] == "/konto" and go("111", "remove") == 403


def test_page_reloads_until_done(net):
    c, client, csrf, o, app = net
    a = client("10.0.0.50"); login(c)
    post(a, "/konto/login", name="alice", password="korrekt-pferd-batterie")
    tok = re.search(r'name="csrf" value="([^"]+)"', a.get("/konto").text)[1]
    new = lambda conn: m.db.run("INSERT INTO conns(device,conn,ip,peer,type,started) VALUES('111',?,'x','9',0,?)", conn, now() - 60).lastrowid
    n1, n2 = new(1), new(2)
    m.db.run("UPDATE devices SET last_seen=? WHERE id='111'", now())
    for who, path, send in ((a, "/konto", lambda: post(a, "/konto", csrf=tok, act="cut", n=n1)), (c, "/admin", lambda: post(c, "/admin/disconnect", csrf=csrf, n=n2))):
        m.cutting.clear(); assert "reload.js" not in who.get(path).text
        assert send().status_code == 303
        p = who.get(path).text; assert "reload.js" in p and "wird getrennt" in p and p.count(">Trennen</button>") == 1
    m.cutting[n2] = now() - 61; p = c.get("/admin").text  # Gerät reagiert nicht: Knopf kommt zurück, kein endloses Neuladen
    assert "reload.js" not in p and "wird getrennt" not in p
    m.cutting[n2] = now(); m.db.run("UPDATE conns SET ended=?", now()); assert "reload.js" not in c.get("/admin").text
    r = c.get("/static/reload.js"); assert r.status_code == 200 and "javascript" in r.headers["content-type"]
    csp = r.headers["content-security-policy"]; assert "script-src 'self';" in csp and "unsafe" not in csp and c.head("/admin/backup").status_code == 200


class FakeSmtp:
    """Kleiner SMTP-Server mit TLS, der alles mitschreibt."""
    def __init__(self, tmp_path, mode="starttls", auth=True, reject=False):
        import socket, ssl, threading
        ca = make_cert(["Test CA"], ca=True); leaf = make_cert(["localhost"], issuer=ca)
        (tmp_path / "c.pem").write_bytes(leaf[2] + leaf[3]); (tmp_path / "ca.pem").write_bytes(ca[2]); self.ca = tmp_path / "ca.pem"
        self.ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH); self.ctx.load_cert_chain(tmp_path / "c.pem")
        self.mode, self.auth, self.reject, self.lines, self.mail = mode, auth, reject, [], b""
        self.sock = socket.create_server(("127.0.0.1", 0)); self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()
    def run(self):
        while True:
            try: con, _ = self.sock.accept()
            except OSError: return
            try: self.talk(con)
            except OSError: pass
            finally: con.close()
    def talk(self, con):
        tls = self.mode == "ssl"
        if tls: con = self.ctx.wrap_socket(con, server_side=True)
        f = con.makefile("rwb"); say = lambda t: (f.write(t.encode() + b"\r\n"), f.flush())
        say("220 hallo")
        while line := f.readline():
            cmd = line.strip().decode(); self.lines.append((tls, cmd)); up = cmd.upper()
            if up.startswith("EHLO"):
                say("250-localhost\r\n" + ("250-STARTTLS\r\n" if self.mode == "starttls" and not tls else "") + ("250-AUTH PLAIN LOGIN XOAUTH2\r\n" if self.auth and tls else "") + "250 SIZE")
            elif up == "STARTTLS":
                say("220 los"); con = self.ctx.wrap_socket(con, server_side=True); tls = True; f = con.makefile("rwb")
            elif up.startswith("AUTH"): say("535 nein" if self.reject else "235 ok")
            elif up == "DATA":
                say("354 los"); body = b""
                while (l := f.readline()) != b".\r\n": body += l
                self.mail = body; say("250 ok")
            elif up == "QUIT": say("221 tschuess"); return
            else: say("250 ok")


def test_mail(env, tmp_path, monkeypatch):
    from email import message_from_bytes, policy
    from app import hostjobs, mail, notify
    c, _, _ = env
    t = admin_session(c); srv = FakeSmtp(tmp_path)
    save = lambda **k: post(c, "/admin/mail", csrf=t, act="save", **{"kind": "smtp", "host": "localhost", "port": srv.port, "security": "starttls", "user": "u", "password": "geheim-pw", "sender": "cp@firma.ch", "to": "a@b.ch, c@d.ch", **k}).status_code
    for bad in ({"host": "a b"}, {"port": "0"}, {"port": "x"}, {"security": "none"}, {"to": ""}, {"to": "a@b.ch\r\nBcc: x@y.z x"}, {"sender": "x"}, {"kind": "x"}, {"password": ""},
                {"kind": "gmail", "user": "keine-adresse"}, {"kind": "m365", "user": "a@b.ch", "tenant": "../x", "client_id": "0" * 36, "client_secret": "s"}):
        assert save(**bad) == 400, bad
    assert post(c, "/admin/mail", csrf=t, act="test").status_code == 400
    assert save() == 303 and "geheim-pw" not in panel_text(c) and b"geheim-pw" not in m.db.setting("mail")
    assert save(password="") == 303 and notify.settings()["password"] == "geheim-pw"  # unverändert
    assert save(password="", host="boese.example") == 400  # Passwort geht nie an einen anderen Server
    test = lambda: post(c, "/admin/mail", csrf=t, act="test")
    r = test(); assert r.status_code == 502 and "nicht vertrauenswürdig" in r.text and not any(x[1].startswith("AUTH") for x in srv.lines)
    monkeypatch.setattr(mail, "OWN_CA", srv.ca)
    r = test(); assert r.status_code == 200, r.text[-300:]
    assert 'href="/admin/mail">Zurück' in r.text  # Bestätigung ist keine Sackgasse
    got = message_from_bytes(srv.mail, policy=policy.default)
    assert got["To"] == "a@b.ch, c@d.ch" and "funktioniert" in got.get_content()
    assert all(tls for tls, l in srv.lines if not l.upper().startswith(("EHLO", "STARTTLS")))  # nichts im Klartext
    # Server ohne TLS bekommt keine Zugangsdaten
    plain = FakeSmtp(tmp_path, mode="keins"); assert save(port=plain.port) == 303
    assert test().status_code == 502 and not any("AUTH" in l or "MAIL" in l for _, l in plain.lines)
    s2 = FakeSmtp(tmp_path, mode="ssl"); monkeypatch.setattr(mail, "OWN_CA", s2.ca)
    assert save(port=s2.port, security="ssl") == 303 and test().status_code == 200
    m.limiter.hits.clear(); s3 = FakeSmtp(tmp_path, reject=True); monkeypatch.setattr(mail, "OWN_CA", s3.ca)
    assert save(port=s3.port) == 303 and "lehnt die Anmeldung ab" in test().text
    # Gmail: Leerzeichen im App-Passwort, M365: Token statt Passwort
    s4 = FakeSmtp(tmp_path); monkeypatch.setattr(mail, "OWN_CA", s4.ca)
    monkeypatch.setattr(mail, "GMAIL", ("localhost", s4.port)); monkeypatch.setattr(mail, "M365", ("localhost", s4.port))
    cfg = {**dict.fromkeys(mail.FIELDS, ""), "kind": "gmail", "user": "a@gmail.com", "password": "abcd efgh", "sender": "a@gmail.com", "to": "x@y.ch"}
    mail.deliver(cfg, mail.build(cfg, "S", "B"))
    assert base64.b64encode(b"\0a@gmail.com\0abcdefgh").decode() in str(s4.lines)
    seen = []
    def ms(req):
        seen.append((str(req.url), parse_qs(req.content.decode()))); return httpx.Response(200, json={"access_token": "TOK"})
    cfg = {**cfg, "kind": "m365", "tenant": "firma.ch", "client_id": "cid", "client_secret": "sec"}
    mail.deliver(cfg, mail.build(cfg, "S", "B", ("b.rcpbackup", b"\0daten")), httpx.MockTransport(ms))
    assert seen[0][0] == "https://login.microsoftonline.com/firma.ch/oauth2/v2.0/token" and seen[0][1]["scope"] == ["https://outlook.office365.com/.default"]
    assert base64.b64encode(b"user=a@gmail.com\x01auth=Bearer TOK\x01\x01").decode() in str(s4.lines)
    part = next(message_from_bytes(s4.mail, policy=policy.default).iter_attachments())
    assert part.get_filename() == "b.rcpbackup" and part.get_content() == b"\0daten"
    with pytest.raises(mail.MailError, match="lehnt die App ab"):
        mail.token(cfg, httpx.MockTransport(lambda r: httpx.Response(401, json={"error": "invalid_client"})))


def test_notifications(env, tmp_path, monkeypatch):
    from app import mail, notify
    c, _, _ = env
    box = lambda: [r["subject"] for r in m.db.all("SELECT subject FROM outbox ORDER BY n")]
    c.post("/api/sysinfo", json={"id": "555", "uuid": UU}); assert box() == []  # ohne E-Mail nichts
    t = admin_session(c)
    m.db.set("mail", m.box.seal({**dict.fromkeys(mail.FIELDS, ""), "kind": "smtp", "to": "a@b.ch"}))
    c.post("/api/sysinfo", json={"id": "556", "uuid": UU}); c.post("/api/sysinfo", json={"id": "556", "uuid": UU2}); c.post("/api/sysinfo", json={"id": "556", "uuid": UU2})
    assert box() == ["[rd.lan] Neues Gerät wartet auf Freigabe", "[rd.lan] Gerät mit falscher Kennung oder ID-Konflikt"]
    for _ in range(7): c.post("/api/login", json={"username": "alice", "password": "falsch", "type": "account"})
    assert box().count("[rd.lan] Viele fehlgeschlagene Anmeldungen") == 1
    post(c, "/admin/mail", csrf=t, act="events", logins="1"); assert notify.enabled("logins") and not notify.enabled("device")
    n = len(box()); c.post("/api/sysinfo", json={"id": "557", "uuid": UU}); assert len(box()) == n
    # Ausfall erst nach drei Versuchen, dann einmal, danach Entwarnung
    post(c, "/admin/mail", csrf=t, act="events", server="1")
    m.cfg.ws = {"id": "127.0.0.1:1", "relay": ""}
    async def check(k):
        for _ in range(k): await notify.check_servers()
    asyncio.run(check(2)); assert len(box()) == n
    asyncio.run(check(3)); assert box()[-1] == "[rd.lan] RustDesk-Server nicht erreichbar" and len(box()) == n + 1
    async def back():
        s = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0); m.cfg.ws["id"] = "127.0.0.1:%d" % s.sockets[0].getsockname()[1]
        await notify.check_servers(); s.close()
    asyncio.run(back()); assert box()[-1] == "[rd.lan] hbbs ist wieder erreichbar"
    # Zustellung: Fehler werden wiederholt, dann aufgegeben und protokolliert
    async def bad(*a, **k): raise mail.MailError("localhost lehnt den Empfänger ab")
    monkeypatch.setattr(mail, "send", bad); m.db.run("DELETE FROM outbox WHERE n>1")
    for _ in range(6):
        assert box(); m.db.run("UPDATE outbox SET due=0"); asyncio.run(notify.send_due())
    assert not box() and "E-Mail nicht zugestellt" in c.get("/admin/protokoll").text and "lehnt den Empfänger ab" in c.get("/admin/mail").text


def test_english(env):
    from tests import texts
    assert texts.missing() == []
    c, _, _ = env
    assert c.get("/sprache/xx").status_code == 404
    r = c.get("/sprache/en"); assert "__Host-rcp_lang=en" in r.headers["set-cookie"]
    t = admin_session(c); device("900"); login(c)
    more = post(c, "/admin/group", csrf=t, act="add", name="G").headers["location"], post(c, "/admin/book", csrf=t, act="add", name="B").headers["location"], f"/admin/user/{uid('alice')}"
    p = "".join(c.get(x).text for x in more) + panel_text(c) + c.get("/konto").text + c.get("/admin/device/900").text
    visible = re.sub(r"<style.*?</style>|<[^>]+>", " ", p)
    assert 'lang="en"' in p and "Operating system" in p
    assert not re.findall(r"\b(?:und|der|die|das|nicht|mit|Gerät\w*|Benutzer|Speichern|Passwort)\b", visible), re.findall(r".{20}\b(?:und|der|die|nicht|mit|Gerät\w*|Passwort)\b.{20}", visible)
    assert "Browser sign-in" in p and "User not found" in c.get("/admin/user/99").text
    assert c.post("/api/login", json={"username": "x", "password": "y", "type": "account"}).json()["error"] == "Benutzername oder Passwort falsch"
    assert m.tr("Dieses Konto wird in authentik verwaltet", "en") == "This account is managed in authentik"


def test_upgrade_from_1_0(tmp_path):
    import sqlite3
    p = tmp_path / "panel.db"; con = sqlite3.connect(p)
    con.executescript("""CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, display TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
      is_admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, pw TEXT, iss TEXT, sub TEXT, created INTEGER NOT NULL, totp BLOB, totp_step INTEGER NOT NULL DEFAULT 0, UNIQUE(iss, sub));
      CREATE TABLE devices(id TEXT PRIMARY KEY, uuid TEXT NOT NULL, approved INTEGER NOT NULL DEFAULT 0, info TEXT NOT NULL DEFAULT '{}', owner INTEGER REFERENCES users ON DELETE SET NULL,
      first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, ip TEXT NOT NULL, mismatches INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE books(guid TEXT PRIMARY KEY, user_id INTEGER NOT NULL UNIQUE REFERENCES users ON DELETE CASCADE);
      CREATE TABLE ab_peers(guid TEXT NOT NULL REFERENCES books ON DELETE CASCADE, peer TEXT NOT NULL, blob BLOB NOT NULL, PRIMARY KEY(guid, peer));
      INSERT INTO users(id,name,created) VALUES(1,'a',1); INSERT INTO books VALUES('g',1); INSERT INTO ab_peers VALUES('g','7',x'00'); INSERT INTO devices VALUES('9','u',1,'{}',1,1,1,'',0);""")
    con.close()
    for _ in range(2):  # zweiter Start ändert nichts mehr
        d = m.DB(str(p)); assert d.one("SELECT peer FROM ab_peers WHERE guid='g'")["peer"] == "7" and d.one("SELECT group_id FROM devices")["group_id"] is None
        d.con.close()
    d = m.DB(str(p)); assert d.one("PRAGMA foreign_keys")[0] == 1
    d.run("DELETE FROM users"); assert not d.one("SELECT 1 FROM ab_peers") and not d.one("SELECT 1 FROM books")  # Verweise sind intakt


def test_full_backup_roundtrip(env, tmp_path):
    from app import backup
    blob = backup.create(m.db.con, "backup-passwort-1", b"RUSTDESK")
    assert b"RUSTDESK" not in blob and backup.read(blob, "backup-passwort-1")["rustdesk.tar.gz"] == b"RUSTDESK"


def test_root_and_admin_from_outside(net):
    from app import notify, totp
    c, client, csrf, o, app = net
    sw = lambda **k: post(c, "/admin/internet", csrf=csrf, **k).status_code
    x = client("8.8.8.8"); inside = client("10.0.0.50")
    assert inside.get("/").headers["location"] == "/konto" and x.get("/").status_code == 404
    assert sw(account="1") == 303 and x.get("/").headers["location"] == "/konto" and x.get("/admin").status_code == 404
    # Erst mit eigener 2FA einschaltbar
    assert sw(admin="1") == 400 and not m.admin_outside
    secret = totp.new_secret(); m.db.run("UPDATE users SET totp=?,totp_step=0 WHERE name='root'", m.box.seal({"secret": secret}))
    assert sw(account="0") == 303 and sw(admin="1") == 303 and m.admin_outside and m.account_outside
    log = lambda name, **k: post(x, "/admin/login", name=name, password="korrekt-pferd-batterie", **k)
    assert "Anmelden" in x.get("/admin").text and x.get("/admin/oidc").status_code == 404
    assert log("root").status_code == 401 and log("alice").headers["location"] == "/konto"
    assert x.get("/admin").headers["location"] == "/konto" and post(x, "/admin/action", csrf="x", act="revoke", target=1).status_code == 403
    m.db.set("mail", m.box.seal({"to": "a@b.ch"}))
    assert log("root", code=totp.code(secret, int(time.time() // 30))).headers["location"] == "/admin"
    assert "Geräte" in x.get("/admin").text and "Zur Verwaltung" in x.get("/konto").text
    assert "aus dem Internet" in m.db.one("SELECT subject FROM outbox ORDER BY n DESC")["subject"]
    # Sitzung ohne 2FA am Konto gilt draussen nicht für die Verwaltung
    m.db.run("UPDATE users SET totp=NULL WHERE name='root'"); assert x.get("/admin").headers["location"] == "/konto"
    m.db.run("UPDATE users SET totp=? WHERE name='root'", m.box.seal({"secret": secret})); assert x.get("/admin").status_code == 200
    m.create_app(); assert m.admin_outside
    # Konto aus schaltet die Verwaltung mit aus, Internet aus schaltet alles aus
    assert sw(account="0") == 303 and not m.admin_outside and x.get("/admin").status_code == 404
    # Jeder Schalter für sich: ohne App-Verbindung bleiben Konto-Seite und Admin-Seite offen, RustDesk nicht
    clients = ("/api/login-options", "/api/users", "/api/oidc/callback", "/oidc/start", "/ws/id")
    sw(admin="1"); sw(on="0"); assert x.get("/admin").status_code == 200 and x.get("/konto").status_code == 200
    for p in clients: assert x.get(p).status_code == 404 and x.get(p).text == "", p
    assert post(x, "/api/login", username="root").status_code == 404
    with pytest.raises(WebSocketDisconnect):
        with x.websocket_connect("/ws/id"): pass
    sw(admin="0"); assert x.get("/admin").status_code == 404 and x.get("/konto").status_code == 200 and x.get("/static/style.css").status_code == 200
    page = panel_text(c); assert "App-Verbindung von aussen" in page and "Konto-Seite offen" in page
    sw(account="0")
    for p in ("/", "/admin", "/konto", "/sprache/en", "/static/style.css", *clients): assert x.get(p).status_code == 404 and x.get(p).text == "", p
    sw(on="1"); assert x.get("/api/login-options").status_code == 200 and x.get("/konto").status_code == 404 and x.get("/admin").status_code == 404
    assert inside.get("/").status_code == 303
    # Ohne Reverse Proxy ist alles zu, und nichts lässt sich einschalten
    sw(admin="1"); post(c, "/admin/proxy", csrf=csrf, proxies="")
    assert not (m.internet or m.account_outside or m.admin_outside)
    assert sw(on="1") == sw(account="1") == sw(admin="1") == 400
    m.create_app(); assert not (m.internet or m.account_outside or m.admin_outside)


def test_update_opens_nothing(net):
    """Daten von früher: Konto-Seite und Admin-Seite wirkten nur mit eingeschalteter App-Verbindung."""
    c, client, csrf, o, app = net
    for on in (False, True):
        m.db.set("internet", b"1" if on else None); m.db.set("outside_split", None)
        for key in ("account_outside", "admin_outside"): m.db.set(key, b"1")
        m.create_app(); assert m.internet is on and m.account_outside is on and m.admin_outside is on
    m.db.set("internet", None); m.create_app(); assert m.account_outside  # danach gilt jeder Schalter für sich


def test_new_event_is_on(env):
    from app import notify
    m.db.set("events", m.box.seal({"on": ["cert"]}))  # gespeichert, als es weniger Ereignisse gab
    assert notify.enabled("outside") and notify.enabled("cert") and not notify.enabled("device")


def test_change_domain(net, monkeypatch):
    c, client, csrf, o, app = net
    dom = lambda **k: post(c, "/admin/domain", csrf=csrf, **k)
    at = lambda h, ip="10.0.0.50": TestClient(app, base_url=f"https://{h}:8443", client=("10.0.0.35", 1), headers={"x-forwarded-for": ip}, follow_redirects=False)
    assert at("neu.firma.ch").get("/konto").status_code == 421
    for bad in ("", "neu", "a b.ch", "10.0.0.1", "neu.ch/x", "neu.ch:443", "a..b", "-x.ch", "<b>.ch", "rd.lan"): assert dom(act="add", domain=bad).status_code == 400, bad
    assert dom(act="add", domain=" https://Neu.Firma.ch/ ").status_code == 303 and m.cfg.hosts == ("rd.lan", "neu.firma.ch")
    # Beide gelten, die Konfiguration zeigt noch die alte
    n = at("neu.firma.ch"); assert n.get("/konto").status_code == 200 and c.get("/admin").status_code == 200
    r = post(n, "/konto/login", name="alice", password="korrekt-pferd-batterie"); assert r.status_code == 403  # fremde Herkunft
    r = n.post("/konto/login", data={"name": "alice", "password": "korrekt-pferd-batterie"}, headers={"origin": "https://neu.firma.ch"}); assert r.headers["location"] == "/konto"
    login(n, "alice", "111"); login(c, "bob", "222", UU2)
    dev = lambda: {d["id"]: d["domain"] for d in m.db.all("SELECT * FROM devices")}
    n.post("/api/heartbeat", json={"id": "111", "uuid": UU}); c.post("/api/heartbeat", json={"id": "222", "uuid": UU2})
    assert dev() == {"111": "neu.firma.ch", "222": "rd.lan"}
    p = c.get("/admin?domain=neu.firma.ch").text; assert ">111<" in p and ">222<" not in p
    # Wechsel nur nach bestandener Prüfung
    seen = []
    async def check(host, ok=False): seen.append(host); return [(ok, "DNS")]
    monkeypatch.setattr(m, "check_domain", check)
    r = dom(act="main", domain="neu.firma.ch"); assert "Trotzdem wechseln" in r.text and m.cfg.host == "rd.lan" and seen == ["neu.firma.ch"]
    m.db.set("rustdesk_key", m.box.seal({"key": "K"}))
    assert dom(act="main", domain="neu.firma.ch", force="1").status_code == 303 and m.cfg.hosts == ("neu.firma.ch", "rd.lan")
    assert json.loads(base64.urlsafe_b64decode(m.client_config()["code"][::-1])) == {"host": "neu.firma.ch", "relay": "neu.firma.ch", "api": "https://neu.firma.ch", "key": "K"}
    assert m.oidc.redirect_uri == "https://neu.firma.ch/api/oidc/callback" and {"https://rd.lan"} <= set(m.cfg.origins)
    assert c.get("/admin").status_code == 200  # alte Domain und Sitzung laufen weiter
    # Entfernen: nicht die Hauptdomain, nicht die eigene, erst nach Rückfrage
    assert dom(act="remove", domain="neu.firma.ch", sure="1").status_code == 400 and dom(act="remove", domain="rd.lan", sure="1").status_code == 400
    a = at("neu.firma.ch"); H = {"origin": "https://neu.firma.ch"}
    a.post("/admin/login", data={"name": "root", "password": "korrekt-pferd-batterie"}, headers=H); t = re.search(r'name="csrf" value="([^"]+)"', a.get("/admin").text)[1]
    r = a.post("/admin/domain", data={"csrf": t, "act": "remove", "domain": "rd.lan"}, headers=H); assert "222" in r.text and "hbbs -r neu.firma.ch" in r.text and len(m.cfg.hosts) == 2
    # Mit install.sh eingerichtet: Der Schritt entfällt, die Compose-Datei gehört dort dem Control Panel
    assert "<code>-r</code>" in a.get("/admin/zugriff").text
    with monkeypatch.context() as mp:
        mp.setattr(m.extra.hostjobs, "manages_rustdesk", lambda: True)
        r = a.post("/admin/domain", data={"csrf": t, "act": "remove", "domain": "rd.lan"}, headers=H); assert "222" in r.text and "hbbs -r" not in r.text
        assert "<code>-r</code>" not in a.get("/admin/zugriff").text
    assert a.post("/admin/domain", data={"csrf": t, "act": "remove", "domain": "rd.lan", "sure": "1"}, headers=H).status_code == 303
    assert c.get("/konto").status_code == 421 and a.get("/admin").status_code == 200
    # Healthcheck benutzt weiter den Namen aus .env, aber nur über Loopback
    assert TestClient(app, base_url=URL, client=("127.0.0.1", 1)).get("/healthz").status_code == 200 and c.get("/healthz").status_code == 421
    m.create_app(); assert m.cfg.hosts == ("neu.firma.ch",)
    # Rettung: neuer Name in .env gewinnt, ebenso domain-reset
    monkeypatch.setenv("PUBLIC_URL", "https://dritte.ch"); m.create_app(); assert m.cfg.hosts == ("dritte.ch", "neu.firma.ch")
    monkeypatch.setenv("PUBLIC_URL", URL); m.create_app(); assert m.cfg.host == "neu.firma.ch"
    from app import cli
    monkeypatch.setattr("sys.argv", ["cli", "domain-reset"]); monkeypatch.setenv("DB_PATH", m.cfg.db_path); cli.main(); m.create_app(); assert m.cfg.hosts == ("rd.lan",)


def test_domain_without_proxy(env):
    c, _, _ = env
    csrf, o = panel(c)
    post(c, "/admin/domain", csrf=csrf, act="add", domain="neu.lan")
    assert "Das Zertifikat gilt nicht für neu.lan" in post(c, "/admin/domain", csrf=csrf, act="main", domain="neu.lan").text and m.cfg.host == "rd.lan"
    ca = make_cert(["CA"], ca=True); leaf = make_cert(["rd.lan", "neu.lan"], issuer=ca)
    m.tls.store([leaf[2], leaf[3]], True); assert m.tls.covers("neu.lan")
    assert post(c, "/admin/domain", csrf=csrf, act="main", domain="neu.lan").status_code == 303 and m.cfg.host == "neu.lan" and m.tls.leaf is not None


def test_first_setup(env, monkeypatch):
    """install.sh richtet Admin, Proxy und Schlüssel über app.cli ein."""
    from app import cli
    c, _, _ = env
    monkeypatch.setenv("DB_PATH", m.cfg.db_path)
    key = base64.b64encode(b"k" * 32).decode()
    for bad in (["x y", PW, "", ""], ["chef", "kurz", "", ""], ["chef", PW, "8.8.8.8", ""], ["chef", PW, "", "abc"]):
        with pytest.raises(SystemExit):
            cli.setup(bad)
    assert not m.db.one("SELECT 1 FROM users WHERE name='chef'")
    cli.setup(["chef", PW, "10.1.2.3", key])
    assert m.db.one("SELECT is_admin FROM users WHERE name='chef'")["is_admin"] == 1
    assert [str(n) for n in m.load_proxies()] == ["10.1.2.3/32"] and m.client_config()["key"] == key
    cli.setup(["chef", PW, "", ""]); assert m.load_proxies()  # leer lässt unverändert
    cli.setup(["", "", "-", ""]); assert not m.load_proxies()


# ---------- ASVS-Härtung 1.0.4 (F1-F4) ----------

def real_cert(ca, host, days):
    """((Zertifikat, Schlüssel), PEM, PEM) mit allen Feldern für die echte Vertrauensprüfung, ausgestellt von ca oder als CA selbst ausgestellt."""
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    from app.cert import name, usage
    t, key = dt.datetime.now(dt.timezone.utc), ec.generate_private_key(ec.SECP256R1())
    up, signer = ca or (None, key)
    b = (x509.CertificateBuilder().subject_name(name(host)).issuer_name(up.subject if up else name(host)).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(t - dt.timedelta(days=90)).not_valid_after(t + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(not ca, None), True).add_extension(usage(not ca), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False))
    if ca:
        b = (b.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
             .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), False))
    cert = b.sign(signer, hashes.SHA256())
    return (cert, key), cert.public_bytes(ser.Encoding.PEM), key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())


def age(c, **headers):
    value = c.get("/konto", headers=headers).headers["strict-transport-security"]
    assert value.startswith("max-age=") and "," not in value and ";" not in value  # ohne includeSubDomains und preload
    return int(value[8:])


def test_hsts_ends_with_own_certificate(env, tmp_path, monkeypatch):
    """Ein abgelaufenes Zertifikat darf den Browser nicht aussperren: Die Frist endet vorher."""
    c, *_ = env
    assert age(c) == 0  # interne CA, löscht auch die Jahresfrist aus 1.0.4 und 1.0.5
    ca, pem, _ = real_cert(None, "Test CA", 400)
    (tmp_path / "ca.pem").write_bytes(pem)
    def use(days):
        _, crt, key = real_cert(ca, "rd.lan", days)
        m.tls.db.run("INSERT OR REPLACE INTO meta VALUES('tls',?)", m.box.seal({"chain": crt.decode(), "key": key.decode()}))
        m.tls.load()
    use(60); assert not m.tls.info["trusted"] and age(c) == 0  # eigene CA
    monkeypatch.setattr("app.tls.certifi.where", lambda: str(tmp_path / "ca.pem"))
    use(60); assert age(c) == 7 * 86400 and not m.notify.cert_warnings()
    use(3); assert 2 * 86400 - 5 <= age(c) <= 2 * 86400 and f"läuft am {m.local_time(now() + 3 * 86400, '%d.%m.%Y')} ab" in m.notify.cert_warnings()[0][1]
    use(0.5); assert age(c) == 0
    use(-1); assert age(c) == 0 and m.tls.ctx is None and "interne" in m.notify.cert_warnings()[0][1]


def test_proxy_certificate_is_watched(env, tmp_path, monkeypatch):
    """Ein echter TLS-Server als Proxy: Datum, Vertrauen, HSTS-Frist und Warnung ohne E-Mail."""
    import ssl, threading, socket as so
    from app import notify
    c, *_ = env
    admin_login(c)
    ca, pem, _ = real_cert(None, "Test CA", 400)
    (tmp_path / "ca.pem").write_bytes(pem)
    monkeypatch.setattr("certifi.where", lambda: str(tmp_path / "ca.pem"))
    def look(days, issuer=ca):
        _, crt, key = real_cert(issuer, "rd.lan", days)
        (tmp_path / "s.pem").write_bytes(crt + key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(tmp_path / "s.pem")
        srv = so.create_server(("127.0.0.1", 0))
        def serve():
            for _ in range(2):
                try: ctx.wrap_socket(srv.accept()[0], server_side=True).close()
                except OSError: pass
        threading.Thread(target=serve, daemon=True).start()
        try: return notify._look("127.0.0.1", srv.getsockname()[1], "rd.lan")
        finally: srv.close()
    real, other = look(60), real_cert(None, "Andere CA", 400)[0]
    assert real[1] and abs(real[0] - now() - 60 * 86400) < 10
    assert look(60, other)[1] is False
    gone = look(-2); assert gone[1] is False and gone[0] < now()
    seen = [real]
    def answer(ip, port, host):
        assert (ip, port, host) == ("10.0.0.5", 443, "rd.lan")
        if seen[0] is None: raise TimeoutError
        return seen[0]
    monkeypatch.setattr(notify, "_look", answer)
    m.proxies = m.parse_proxies("10.0.0.5"); m.cfg.proxied = True
    monkeypatch.setattr(m.cfg, "fixed_port", "")
    via = {"x-forwarded-for": "10.0.0.9"}
    assert age(c, **via) == 0  # noch nicht geprüft
    asyncio.run(notify.recheck_certs()); assert age(c, **via) == 7 * 86400
    assert age(c, **{"x-forwarded-for": "10.0.0.9, 10.0.0.5"}) == 0  # noch ein Proxy davor: dessen Zertifikat ist unbekannt
    seen[0] = None; asyncio.run(notify.check_certs()); assert age(c, **via) == 7 * 86400  # kurz nicht erreichbar
    seen[0] = (now() + 5 * 86400 + 60, True); asyncio.run(notify.check_certs())
    assert 4 * 86400 <= age(c, **via) <= 4 * 86400 + 60
    for page in ("/admin", "/admin/zugriff"):
        assert f"für rd.lan läuft am {m.local_time(seen[0][0], '%d.%m.%Y')} ab" in c.get(page, headers=via).text and not notify.settings()
    seen[0] = gone; asyncio.run(notify.check_certs())
    assert age(c, **via) == 0 and "ist abgelaufen" in c.get("/admin", headers=via).text


def test_server_certificate_warning(env, tmp_path, monkeypatch):
    """Auch das Zertifikat der internen CA oder aus custom-cert/ wird überwacht."""
    c, *_ = env
    monkeypatch.setenv("TLS_DIR", str(tmp_path))
    ca = real_cert(None, "CA", 400)[0]
    (tmp_path / "server.crt").write_bytes(real_cert(ca, "rd.lan", 100)[1]); assert not m.notify.cert_warnings()
    (tmp_path / "server.crt").write_bytes(real_cert(ca, "rd.lan", 10)[1]); assert "force-recreate" in m.notify.cert_warnings()[0][1]


def test_weak_password_rejected(env):
    """F2 (ASVS V6.2.4/V6.2.11): häufige, wiederholte und projektbezogene Passwörter abweisen."""
    from app.weakpw import weak_password
    for bad in ("passwordpassword", "123456789012", "abcabcabcabc", "rustdesk-panel12",
                "qwertyuiop1234", "password12345", "Welcome12345", "iloveyou1234", "!!Princess2026", "1234567890123"):
        assert weak_password(bad, "root", "rd.lan"), bad
    for good in ("korrekt-pferd-batterie", "neues-passwort-1", "lang-genug-123", "T7x!muede-wald"):
        assert not weak_password(good, "root", "rd.lan"), good
    assert weak_password("firma-intern-99", "root", "panel.firma.ch")  # Domain-Label als Kontextwort
    # über die API: adduser und eigene Passwortänderung
    csrf, o = panel(c := env[0])
    assert c.post("/admin/action", data={"act": "adduser", "name": "neu2", "password": "passwordpassword", "csrf": csrf}, headers=o).status_code == 400
    assert c.post("/admin/action", data={"act": "adduser", "name": "neu2", "password": "T7x!muede-wald", "csrf": csrf}, headers=o).status_code == 303


def test_totp_code_single_use_under_race(env):
    """F4 (ASVS V6.5.1): derselbe TOTP-Code darf auch bei gleichzeitigen Anmeldungen nur einmal gelten."""
    from app import totp
    from starlette.exceptions import HTTPException
    from starlette.requests import Request
    uid_alice = uid("alice")
    secret = totp.new_secret()
    m.db.run("UPDATE users SET totp=?, totp_step=0 WHERE id=?", m.box.seal({"secret": secret}), uid_alice)
    code = totp.code(secret, int(time.time() // 30))
    req = Request({"type": "http", "headers": [], "client": ("10.0.0.5", 1)})
    # Zwei Anmeldungen, die beide denselben (veralteten) totp_step gelesen haben
    u1 = m.db.one("SELECT * FROM users WHERE id=?", uid_alice)
    u2 = m.db.one("SELECT * FROM users WHERE id=?", uid_alice)
    m.check_totp(req, u1, code)                 # erste löst den Code ein
    with pytest.raises(HTTPException):
        m.check_totp(req, u2, code)             # zweite mit demselben Code wird abgewiesen


def test_gateway_rejects_ambiguous_messages():
    """F-frühere Lücke / ASVS V8.3.1: mehrdeutige Protobuf-Nachrichten werden abgewiesen."""
    from app import gateway as g
    with pytest.raises(g.Bad):                  # zwei Nachrichtentypen in einer RendezvousMessage
        g.kind_of(g.blob(g.PUNCH_HOLE, b"") + g.blob(g.REQUEST_RELAY, b""))
    with pytest.raises(g.Bad):                  # dasselbe Feld doppelt
        g.fields(g.blob(1, b"a") + g.blob(1, b"b"), single=True)
    assert g.kind_of(g.blob(g.PUNCH_HOLE, g.blob(1, b"id")))[0] == g.PUNCH_HOLE  # eindeutig bleibt lesbar


def test_strict_mode_requires_token(env):
    """ASVS V8.3.1: mit 'Rechte erzwingen' wird eine Verbindung ohne gültiges Token abgewiesen."""
    from app import gateway as g
    m.strict = True
    try:
        pol = m.Policy("203.0.113.9", external=False)
        with pytest.raises(g.Refused):          # PunchHoleRequest (kind 8) ohne Token
            pol.outgoing(g.blob(8, g.blob(1, b"111")))
    finally:
        m.strict = False


def test_relay_external_idle_closes_without_upstream(monkeypatch):
    """F1 (ASVS V2.4.1/V15.2.2): eine Relay-Verbindung von aussen ohne Nachricht wird nach kurzer
    Frist getrennt und belegt vorher keine Upstream-Verbindung (kein dauerhaft offener Slot)."""
    from app import gateway as g
    monkeypatch.setattr(g, "FIRST_RELAY", 0.05)
    opened = []
    monkeypatch.setattr(g.websockets, "connect", lambda *a, **k: opened.append(1))
    class WS:
        accepted = False
        async def accept(self): self.accepted = True
        async def receive(self): await asyncio.sleep(1)  # Client schickt nie etwas
    class Pol:
        external = True
        def relay(self, data): raise AssertionError("darf ohne Nachricht nicht geprüft werden")
    ws = WS()
    asyncio.run(g.forward(ws, "host:1", "relay", "203.0.113.9", 1000, None, Pol()))
    assert ws.accepted and not opened  # angenommen, aber keine Upstream-Verbindung, sauber beendet


def test_weak_password_list():
    """ASVS V6.2.4: mindestens 3000 häufige Passwörter, die zur Passwortregel passen."""
    from app import weakpw
    words = [base64.b64decode(x).decode() for x in weakpw.COMMON]
    assert sum(len(x) >= 12 for x in words) == 10000 and all(weakpw.weak_password(x) for x in words[:500])


def test_cli_refuses_weak_password(env, monkeypatch, capsys):
    """Das erste Admin-Passwort und das Notfallkonto gehen durch dieselbe Prüfung."""
    from app import cli
    monkeypatch.setenv("DB_PATH", m.cfg.db_path)
    before = m.db.one("SELECT COUNT(*) c FROM users")["c"]
    with pytest.raises(SystemExit) as stop:
        cli.setup(["chefin", "welcome12345", "", ""])
    assert stop.value.code == cli.WEAK and "zu erraten" in capsys.readouterr().err
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: "chefin-2026-ok")
    monkeypatch.setattr(cli.sys, "argv", ["cli", "admin", "chefin"])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert stop.value.code == cli.WEAK and m.db.one("SELECT COUNT(*) c FROM users")["c"] == before


def test_waiting_connections_are_capped(env, monkeypatch):
    """Wartende Verbindungen von aussen belegen nur einen Teil der Plätze, interne betrifft das nicht."""
    m.cfg.ws = {"id": "", "relay": "127.0.0.1:1"}
    monkeypatch.setattr(m, "WS_WAITING", 1)
    monkeypatch.setattr(m, "internet", True)
    monkeypatch.setattr(m.gateway, "FIRST_RELAY", 0.3)
    class WS:
        path_params, headers = {"kind": "relay"}, {}
        def __init__(self): self.accepts, self.codes = 0, []
        async def accept(self): self.accepts += 1
        async def receive(self): await asyncio.sleep(60)
        async def close(self, code): self.codes.append(code)
    monkeypatch.setattr(m, "client_ip", lambda ws: "203.0.113.9")
    async def run():
        monkeypatch.setattr(m, "outside", lambda ws: True)
        one, two, inner = WS(), WS(), WS()
        first = asyncio.create_task(m.ws_proxy(one)); await asyncio.sleep(0.05)
        await m.ws_proxy(two)
        assert one.accepts == 1 and two.accepts == 0 and two.codes == [1013]
        monkeypatch.setattr(m, "outside", lambda ws: False)
        third = asyncio.create_task(m.ws_proxy(inner)); await asyncio.sleep(0.05)
        assert inner.accepts == 1
        await first; third.cancel(); await asyncio.gather(third, return_exceptions=True)
        assert not m.ws_waiting and not m.ws_open
    asyncio.run(run())


@pytest.fixture
def port(env, tmp_path, monkeypatch):
    """Der echte Server mit TLS auf einem freien Port, mit kleinen Grenzen."""
    import threading
    from app import serve
    _, crt, key = real_cert(real_cert(None, "CA", 400)[0], "rd.lan", 100)
    (tmp_path / "server.crt").write_bytes(crt); (tmp_path / "server.key").write_bytes(key)
    for name, value in dict(TLS_WAITING=20, IDLE_WAITING=10, ACCEPTS=8, TLS_SECONDS=1).items():
        monkeypatch.setattr(serve, name, value)
    monkeypatch.setattr(serve.GuardedH11, "alive", {})
    server = serve.build(env[2], str(tmp_path), "127.0.0.1", 0)
    thread = threading.Thread(target=serve.run, args=(server,), daemon=True); thread.start()
    while not server.started: time.sleep(0.01)
    yield serve.GuardedH11.door.getsockname()[1]
    server.should_exit = True; thread.join(10); serve.GuardedH11.door = None


def dial(port, ip="127.0.0.1", tls=True):
    import socket, ssl
    s = socket.create_connection(("127.0.0.1", port), 5, (ip, 0))
    if not tls: return s
    ctx = ssl.create_default_context(); ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(s)


def alive(s):
    s.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
    got = b""
    while not got.endswith(b"\r\n\r\nok") and (part := s.recv(4096)): got += part
    return got.startswith(b"HTTP/1.1 200")


def test_one_device_cannot_fill_the_server(port):
    """Offene Verbindungen ohne TLS oder ohne Anfrage verdrängen nur die eigenen, nicht die anderer."""
    from app import serve
    other = dial(port, "127.0.0.2"); assert alive(other)
    half = dial(port, "127.0.0.2", tls=False)
    for tls in (False, True):
        held = [dial(port, "127.0.0.3", tls) for _ in range(60)]
        time.sleep(0.3)
        assert len(serve.GuardedH11.door.waiting) <= 20 and len(serve.GuardedH11.alive) <= 10
        if not tls:
            held[-1].settimeout(0.1); held[0].settimeout(0.1); half.settimeout(0.1)
            for s in (held[-1], half):
                with pytest.raises(TimeoutError): s.recv(1)   # die neusten und die der anderen bleiben
            assert held[0].recv(1) == b""
        assert alive(other) and alive(dial(port, "127.0.0.4")) and alive(dial(port, "127.0.0.3"))
        for s in held: s.close()
    other.close(); half.close()


def test_many_clients_behind_one_address(port):
    """Reverse Proxy und NAT: Viele Clients kommen von derselben Adresse und werden alle bedient."""
    from concurrent.futures import ThreadPoolExecutor
    def one(_):
        with dial(port) as s: return alive(s)
    with ThreadPoolExecutor(8) as pool:
        assert all(pool.map(one, range(150)))


def test_tls_must_start_soon(port):
    from app import serve
    s = dial(port, tls=False); begun = time.monotonic()
    assert s.recv(1) == b"" and 0.8 < time.monotonic() - begun < 3 and not serve.GuardedH11.door.waiting


def test_expired_certificate_is_dropped_at_once(port):
    """Nicht erst beim stündlichen Aufräumen: Schon die nächste Verbindung bekommt wieder die interne CA."""
    from cryptography import x509
    _, crt, key = real_cert(real_cert(None, "Eigene", 400)[0], "rd.lan", 1.5 / 86400)
    m.tls.db.run("INSERT OR REPLACE INTO meta VALUES('tls',?)", m.box.seal({"chain": crt.decode(), "key": key.decode()})); m.tls.load()
    def issuer():
        with dial(port) as s: return x509.load_der_x509_certificate(s.getpeercert(True)).issuer.rfc4514_string()
    assert issuer() == "CN=Eigene"
    time.sleep(2)
    assert issuer() == "CN=CA" and "nicht mehr nutzbar" in m.notify.cert_warnings()[0][1]
