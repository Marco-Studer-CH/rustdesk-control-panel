# SPDX-License-Identifier: AGPL-3.0-only
"""Prüft hochgeladene Zertifikate und tauscht sie im laufenden Betrieb aus."""
import contextlib
import datetime as dt
import io
import os
import re
import ssl
import tempfile
import warnings
import zipfile

import certifi
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"
MAX_FILE = 64 * 1024
PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.+?-----END \1-----", re.S)


class CertError(Exception):
    pass


def _unpack(files: list[bytes]) -> bytes:
    """Fügt PEM-Dateien und ZIP-Inhalte zusammen. Dateinamen spielen keine Rolle."""
    out = []
    for data in files:
        if not data.startswith(b"PK\x03\x04"):
            out.append(data)
            continue
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if len(z.infolist()) > 20:
                    raise CertError("Das ZIP enthält zu viele Dateien")
                for item in z.infolist():
                    if not item.is_dir():
                        with z.open(item) as f:
                            part = f.read(MAX_FILE + 1)
                        if len(part) > MAX_FILE:
                            raise CertError("Eine Datei im ZIP ist zu gross")
                        out.append(part)
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError) as exc:
            raise CertError("Das ZIP ist beschädigt oder mit Passwort geschützt") from exc
    return b"\n".join(out)


def _covers(cert: x509.Certificate, host: str) -> bool:
    try:
        names = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return False
    parent = host.split(".", 1)[-1]
    allowed = {host} | ({"*." + parent} if "." in parent else set())  # "*.lan" gilt nirgends
    return any(n.lower() in allowed for n in names)


def _public(key) -> bytes:
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def trusted(chain: list[x509.Certificate], host: str) -> bool:
    """Wird das Zertifikat ohne eigene CA auf den Clients akzeptiert?"""
    roots = []
    with open(certifi.where(), "rb") as f:
        for m in PEM.finditer(f.read()):
            with contextlib.suppress(ValueError), warnings.catch_warnings():
                warnings.simplefilter("ignore")  # einzelne alte Stammzertifikate sind unsauber
                roots.append(x509.load_pem_x509_certificate(m[0]))
    store = Store(roots)
    try:
        PolicyBuilder().store(store).build_server_verifier(x509.DNSName(host)).verify(
            chain[0], chain[1:])
        return True
    except (VerificationError, ValueError, UnsupportedAlgorithm):
        return False


def parse(files: list[bytes], host: str) -> tuple[bytes, bytes, list[x509.Certificate]]:
    blocks = [(m[1], m[0]) for m in PEM.finditer(_unpack(files))]
    try:
        certs = [x509.load_pem_x509_certificate(raw) for kind, raw in blocks
                 if kind == b"CERTIFICATE"]
        raw_keys = [raw for kind, raw in blocks if kind.endswith(b"PRIVATE KEY")]
        if any(b"ENCRYPTED" in raw for raw in raw_keys):
            raise CertError("Der private Schlüssel ist mit einem Passwort geschützt")
        keys = [serialization.load_pem_private_key(raw, None) for raw in raw_keys]
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CertError("Zertifikat oder Schlüssel ist nicht lesbar") from exc
    if not certs:
        raise CertError("Kein Zertifikat gefunden (PEM-Format nötig)")
    if len({_public(k.public_key()) for k in keys}) != 1:
        raise CertError("Es muss genau ein privater Schlüssel dabei sein")
    key = keys[0]
    if not (isinstance(key, ec.EllipticCurvePrivateKey)
            or isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048):
        raise CertError("Schlüssel muss EC oder RSA ab 2048 Bit sein")
    leaf = next((c for c in certs if _public(c.public_key()) == _public(key.public_key())), None)
    if leaf is None:
        raise CertError("Der private Schlüssel gehört nicht zu diesem Zertifikat")
    if not _covers(leaf, host):
        raise CertError(f"Das Zertifikat gilt nicht für {host}")
    now = dt.datetime.now(dt.timezone.utc)
    if not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc:
        raise CertError("Das Zertifikat ist abgelaufen oder noch nicht gültig")
    # Kette in der richtigen Reihenfolge, ohne Stammzertifikat
    chain = [leaf]
    while len(chain) < 6:
        issuer = next((c for c in certs if c.subject == chain[-1].issuer and c not in chain
                       and c.subject != c.issuer), None)
        if issuer is None:
            break
        chain.append(issuer)
    pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain)
    return pem, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()), chain


def harden(ctx: ssl.SSLContext) -> ssl.SSLContext:
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION | ssl.OP_NO_TICKET
    return ctx


def context(chain: bytes, key: bytes) -> ssl.SSLContext:
    ctx = harden(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    ctx.set_ciphers(CIPHERS)
    # Python kann nur aus Dateien laden. /tmp liegt im RAM, die Datei wird sofort gelöscht.
    fd, path = tempfile.mkstemp()
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(key + b"\n" + chain)
        ctx.load_cert_chain(path)
    except ssl.SSLError as exc:
        raise CertError("OpenSSL lehnt das Zertifikat ab") from exc
    finally:
        os.unlink(path)
    return ctx


class Tls:
    """Eigenes Zertifikat, solange es gültig ist, sonst das der internen CA."""

    def __init__(self, db, box, host: str) -> None:
        self.db, self.box, self.host = db, box, host
        self.ctx: ssl.SSLContext | None = None
        self.info: dict = {}
        self.leaf: x509.Certificate | None = None

    def load(self) -> None:
        self.ctx, self.info, self.leaf = None, {}, None
        row = self.db.one("SELECT value FROM meta WHERE name='tls'")
        if not row:
            return
        data = self.box.open(row["value"])
        try:
            pem, key, chain = parse([data["chain"].encode(), data["key"].encode()], self.host)
            self.ctx = context(pem, key)
        except CertError as exc:
            self.info = {"error": str(exc)}
            return
        self.leaf = chain[0]
        issuer = chain[0].issuer.rfc4514_string()
        end = chain[0].not_valid_after_utc
        self.info = {"issuer": issuer, "until": end.strftime("%Y-%m-%d"),
                     "days": (end - dt.datetime.now(dt.timezone.utc)).days,
                     "trusted": trusted(chain, self.host)}

    def expired(self) -> bool:
        return self.leaf is not None and dt.datetime.now(dt.timezone.utc) >= self.leaf.not_valid_after_utc

    def covers(self, host: str) -> bool:
        """Gilt das hochgeladene Zertifikat für diesen Namen? Die interne CA kann nur einen."""
        return self.leaf is not None and _covers(self.leaf, host)

    def store(self, files: list[bytes], allow_untrusted: bool) -> None:
        pem, key, chain = parse(files, self.host)
        if not allow_untrusted and not trusted(chain, self.host):
            raise CertError("Clients würden dieses Zertifikat nicht akzeptieren. Meist fehlt das "
                            "Zwischenzertifikat (fullchain statt cert hochladen)")
        context(pem, key)  # erst testen, dann speichern
        self.db.run("INSERT OR REPLACE INTO meta VALUES('tls',?)",
                    self.box.seal({"chain": pem.decode(), "key": key.decode()}))
        self.load()

    def remove(self) -> None:
        self.db.run("DELETE FROM meta WHERE name='tls'")
        self.load()
