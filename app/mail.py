# SPDX-License-Identifier: AGPL-3.0-only
"""E-Mail über Gmail, Microsoft 365 (OAuth) oder jeden SMTP-Server. Immer verschlüsselt."""
import asyncio
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

import certifi
import httpx

GMAIL = ("smtp.gmail.com", 587)
M365 = ("smtp.office365.com", 587)
# Gmail erlaubt 25 MB samt Kodierung (+37 %). Grösseres wird nur gemeldet, nicht angehängt.
MAX_FILE = 17 * 1024 * 1024
FIELDS = ("kind", "host", "port", "security", "user", "password", "sender", "to", "tenant",
          "client_id", "client_secret")
OWN_CA = Path("/custom/mail-ca.pem")


class MailError(Exception):
    pass


def context() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=certifi.where())
    if OWN_CA.is_file():
        ctx.load_verify_locations(OWN_CA)
        # Interne CAs lassen oft formale Felder weg, die Python seit 3.13 verlangt
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def server(cfg: dict) -> tuple[str, int, str]:
    if cfg["kind"] == "gmail":
        return *GMAIL, "starttls"
    if cfg["kind"] == "m365":
        return *M365, "starttls"
    return cfg["host"], int(cfg["port"]), cfg["security"]


def recipients(cfg: dict) -> list[str]:
    return [x for x in cfg["to"].replace(";", ",").replace(",", " ").split() if x]


def token(cfg: dict, transport=None) -> str:
    """Zugriffstoken der App (Client Credentials), ohne Benutzerpasswort."""
    try:
        with httpx.Client(timeout=15, transport=transport) as http:
            reply = http.post(
                f"https://login.microsoftonline.com/{cfg['tenant']}/oauth2/v2.0/token",
                data={"client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
                      "scope": "https://outlook.office365.com/.default",
                      "grant_type": "client_credentials"})
            data = reply.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise MailError("Microsoft ist nicht erreichbar") from exc
    if "access_token" not in data:
        # Nur die erste Zeile: Danach folgen Kennungen, die niemandem helfen
        detail = str(data.get("error_description") or data.get("error") or "").splitlines()
        raise MailError(f"Microsoft lehnt die App ab: {detail[0][:200] if detail else 'unbekannt'}")
    return data["access_token"]


def build(cfg: dict, subject: str, body: str, file: tuple[str, bytes] | None = None):
    msg = EmailMessage()
    msg["Subject"] = " ".join(subject.split())
    msg["From"] = cfg["sender"]
    msg["To"] = ", ".join(recipients(cfg))
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=cfg["sender"].rpartition("@")[2] or None)
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(body)
    if file:
        msg.add_attachment(file[1], maintype="application", subtype="octet-stream",
                           filename=file[0])
    return msg


def deliver(cfg: dict, msg: EmailMessage, transport=None) -> None:
    host, port, security = server(cfg)
    try:
        ctx = context()
        if security == "ssl":
            smtp = smtplib.SMTP_SSL(host, port, timeout=30, context=ctx)
        else:
            smtp = smtplib.SMTP(host, port, timeout=30)
        with smtp:
            if security != "ssl":
                smtp.starttls(context=ctx)  # ohne STARTTLS bricht das hier ab
            smtp.ehlo()
            if cfg["kind"] == "m365":
                bearer = f"user={cfg['user']}\x01auth=Bearer {token(cfg, transport)}\x01\x01"
                smtp.auth("XOAUTH2", lambda challenge=None: "" if challenge else bearer)
            elif cfg["user"]:
                password = cfg["password"]
                smtp.login(cfg["user"], password.replace(" ", "") if cfg["kind"] == "gmail"
                           else password)
            smtp.send_message(msg)
    except smtplib.SMTPAuthenticationError as exc:
        raise MailError(f"{host} lehnt die Anmeldung ab ({exc.smtp_code})") from exc
    except smtplib.SMTPNotSupportedError as exc:
        raise MailError(f"{host} bietet keine Verschlüsselung oder Anmeldung an") from exc
    except smtplib.SMTPRecipientsRefused as exc:
        raise MailError(f"{host} lehnt den Empfänger ab") from exc
    except smtplib.SMTPResponseException as exc:
        raise MailError(f"{host} meldet {exc.smtp_code}: "
                        f"{str(exc.smtp_error, 'utf-8', 'replace') if isinstance(exc.smtp_error, bytes) else exc.smtp_error}"[:300]) from exc
    except ssl.SSLCertVerificationError as exc:
        raise MailError(f"Das Zertifikat von {host} ist nicht vertrauenswürdig") from exc
    except (OSError, smtplib.SMTPException) as exc:
        raise MailError(f"Keine Verbindung zu {host}:{port} ({type(exc).__name__})") from exc


async def send(cfg: dict, subject: str, body: str, file=None, transport=None) -> None:
    await asyncio.to_thread(deliver, cfg, build(cfg, subject, body, file), transport)
