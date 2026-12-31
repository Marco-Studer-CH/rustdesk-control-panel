# SPDX-License-Identifier: AGPL-3.0-only
"""OpenID Connect: Authorization Code Flow mit PKCE, state und nonce."""
import base64
import hashlib
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode

import httpx
import jwt

from .core import Config, new_token

ALGS = ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA"]
FLOW_SECONDS = 300
MAX_FLOWS = 500


class OidcError(Exception):
    pass


@dataclass
class Flow:
    kind: str  # "device" oder "admin"
    ip: str
    device: str = ""
    uuid: str = ""
    label: str = ""
    os: str = ""
    start: str = field(default_factory=new_token)
    poll: str = field(default_factory=new_token)
    state: str = field(default_factory=new_token)
    nonce: str = field(default_factory=new_token)
    verifier: str = field(default_factory=new_token)
    browser: str = ""
    csrf: str = field(default_factory=new_token)
    candidate: int | None = None  # angemeldet, aber noch nicht bestätigt
    user_id: int | None = None  # bestätigt
    denied: bool = False
    born: float = field(default_factory=time.monotonic)


class Oidc:
    def __init__(self, cfg: Config, transport=None) -> None:
        self.cfg = cfg
        self.flows: list[Flow] = []
        self.meta: dict | None = None
        self.keys: jwt.PyJWKSet | None = None
        self.keys_at = 0.0
        ctx = ssl.create_default_context()
        if cfg.oidc_ca:
            ctx.load_verify_locations(cfg.oidc_ca)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.http = httpx.AsyncClient(verify=ctx, timeout=10, transport=transport,
                                      follow_redirects=False, trust_env=False)

    @property
    def redirect_uri(self) -> str:
        return self.cfg.public_url + "/api/oidc/callback"

    def _prune(self) -> None:
        limit = time.monotonic() - FLOW_SECONDS
        self.flows = [f for f in self.flows if f.born > limit]

    def add(self, flow: Flow) -> Flow:
        self._prune()
        if len(self.flows) >= MAX_FLOWS:
            raise OidcError("Zu viele offene Anmeldungen")
        self.flows.append(flow)
        return flow

    def find(self, attr: str, value: str) -> Flow | None:
        self._prune()
        return next((f for f in self.flows if value and getattr(f, attr) == value), None)

    def drop(self, flow: Flow) -> None:
        self.flows = [f for f in self.flows if f is not flow]

    async def _json(self, method: str, url: str, **kw) -> dict:
        if not url.startswith("https://"):
            raise OidcError("Anbieter liefert eine unverschlüsselte Adresse")
        try:
            resp = await self.http.request(method, url, **kw)
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OidcError(f"Anbieter nicht erreichbar ({type(exc).__name__})") from exc
        if resp.status_code != 200 or not isinstance(data, dict):
            raise OidcError(f"Anbieter antwortet mit HTTP {resp.status_code}")
        return data

    async def _meta(self) -> dict:
        if self.meta is None:
            meta = await self._json(
                "GET", self.cfg.issuer.rstrip("/") + "/.well-known/openid-configuration")
            if meta.get("issuer") != self.cfg.issuer:
                raise OidcError("Issuer stimmt nicht mit OIDC_ISSUER überein (Schrägstrich prüfen)")
            self.meta = meta
        return self.meta

    async def authorize_url(self, flow: Flow) -> str:
        meta = await self._meta()
        url = meta["authorization_endpoint"]
        if not url.startswith("https://"):
            raise OidcError("Anbieter liefert eine unverschlüsselte Adresse")
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(flow.verifier.encode()).digest()).rstrip(b"=").decode()
        return url + ("&" if "?" in url else "?") + urlencode({
            "response_type": "code", "client_id": self.cfg.client_id,
            "redirect_uri": self.redirect_uri, "scope": "openid profile email",
            "state": flow.state, "nonce": flow.nonce,
            "code_challenge": challenge, "code_challenge_method": "S256"})

    async def _key(self, kid: str | None):
        def pick():
            keys = self.keys.keys if self.keys else []
            return next((k for k in keys if kid is None or k.key_id == kid), None)
        key = pick()
        # Neue Schlüssel höchstens alle 30 s nachladen
        if key is None or time.monotonic() - self.keys_at > 3600:
            if self.keys is None or time.monotonic() - self.keys_at > 30:
                meta = await self._meta()
                self.keys = jwt.PyJWKSet.from_dict(await self._json("GET", meta["jwks_uri"]))
                self.keys_at = time.monotonic()
                key = pick()
        if key is None:
            raise OidcError("Unbekannter Signaturschlüssel")
        return key

    async def claims(self, flow: Flow, code: str) -> dict:
        meta = await self._meta()
        tok = await self._json("POST", meta["token_endpoint"], data={
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": self.redirect_uri, "client_id": self.cfg.client_id,
            "client_secret": self.cfg.client_secret, "code_verifier": flow.verifier})
        raw = tok.get("id_token", "")
        try:
            head = jwt.get_unverified_header(raw)
            if head.get("alg") not in ALGS:
                raise OidcError("Signaturverfahren nicht erlaubt (Signing Key in authentik setzen)")
            key = await self._key(head.get("kid"))
            claims = jwt.decode(raw, key.key, algorithms=[head["alg"]],
                                audience=self.cfg.client_id, issuer=self.cfg.issuer, leeway=30,
                                options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]})
        except (jwt.PyJWTError, TypeError, KeyError) as exc:
            raise OidcError(f"ID-Token ungültig ({type(exc).__name__})") from exc
        if claims["nonce"] != flow.nonce:
            raise OidcError("nonce stimmt nicht")
        need_groups = self.cfg.user_group or self.cfg.admin_group
        if need_groups and "groups" not in claims and meta.get("userinfo_endpoint"):
            info = await self._json("GET", meta["userinfo_endpoint"], headers={
                "Authorization": "Bearer " + str(tok.get("access_token", ""))})
            if info.get("sub") != claims["sub"]:
                raise OidcError("userinfo gehört zu einem anderen Benutzer")
            claims = {**info, **claims}
        return claims
