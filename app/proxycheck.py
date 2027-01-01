# SPDX-License-Identifier: AGPL-3.0-only
"""Prüft den Weg Client > Reverse Proxy > Control Panel > hbbs von aussen, wie ein echter Client."""
import asyncio
import re
import secrets
import socket
import ssl

import certifi
import httpx
import websockets

from .gateway import blob, kind_of

pending: dict[str, tuple[str, str] | None] = {}  # Prüfnummer > (Absender, erkannter Client)


def arrived(number: str, peer: str, client: str) -> bool:
    if number not in pending:
        return False
    pending[number] = (peer, client)
    return True


async def _tls(host: str, ip: str, port: int, verify: bool):
    ctx = ssl.create_default_context(cafile=certifi.where())
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    async with asyncio.timeout(8):
        _, writer = await asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host)
        writer.close()


async def check(host: str, ip: str, port: int, trusted, longest: int) -> list[tuple[bool, str]]:
    out: list[tuple[bool, str]] = []
    verify = True
    try:
        await _tls(host, ip, port, True)
        out.append((True, f"{ip}:{port} antwortet, das Zertifikat ist gültig für {host}"))
    except ssl.SSLCertVerificationError as exc:
        verify = False
        out.append((False, f"{ip}:{port} zeigt kein gültiges Zertifikat für {host}: "
                           f"{exc.verify_message}. Im Proxy unter SSL das richtige wählen"))
    except (OSError, TimeoutError) as exc:
        return [(False, f"{ip}:{port} ist nicht erreichbar ({type(exc).__name__}). "
                        "Stimmt die IP des Proxys?")]
    ctx = ssl.create_default_context(cafile=certifi.where())
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE

    number = secrets.token_urlsafe(16)
    pending[number] = None
    try:
        async with httpx.AsyncClient(verify=ctx, timeout=10, trust_env=False) as http:
            resp = await http.get(f"https://{ip}:{port}/proxycheck/{number}",
                                  headers={"Host": host}, extensions={"sni_hostname": host})
        seen = pending[number]
    except httpx.HTTPError as exc:
        return [*out, (False, f"Der Proxy bricht die Anfrage ab ({type(exc).__name__})")]
    finally:
        pending.pop(number, None)
    if seen is None:
        return [*out, (False, f"Die Anfrage kommt nicht beim Control Panel an, der Proxy meldet HTTP "
                              f"{resp.status_code}. Prüfe Schema, Ziel und Port im Proxy")]
    if resp.status_code != 200:
        return [*out, (False, f"Der Proxy verändert die Antwort (HTTP {resp.status_code})")]
    out.append((True, "Der Proxy erreicht das Control Panel"))
    ages = re.findall(r"max-age\s*=\s*\"?(\d{1,12})", resp.headers.get("strict-transport-security", ""), re.I)
    if any(int(age) > longest for age in ages):
        out.append((False, "Der Proxy setzt selbst HSTS. Schalte das dort aus, sonst sperrt ein abgelaufenes "
                           "Zertifikat die Browser lange aus"))
    peer, client = seen
    if not trusted(peer):
        out.append((False, f"Das Control Panel sieht den Proxy als {peer}. Trage diese Adresse ein"))
    elif client == peer:
        out.append((False, "Der Proxy schickt die Client-Adresse nicht mit (X-Forwarded-For)"))
    else:
        out.append((True, f"Der Proxy kommt von {peer} und meldet die Client-Adresse"))

    try:
        async with asyncio.timeout(12):
            async with websockets.connect(f"wss://{host}/ws/id", host=ip, port=port, ssl=ctx,
                                          server_hostname=host, proxy=None,
                                          compression=None) as ws:
                await ws.send(blob(20, b""))  # TestNatRequest, beantwortet nur hbbs
                answer = await ws.recv()
        ok = isinstance(answer, bytes) and kind_of(answer)[0] == 21
        out.append((ok, "WebSocket läuft durch bis zu hbbs" if ok else "hbbs antwortet unerwartet"))
    except websockets.InvalidStatus as exc:
        out.append((False, f"Der Proxy lehnt WebSocket ab (HTTP {exc.response.status_code}). "
                           "Schalte die WebSocket-Unterstützung ein"))
    except (OSError, TimeoutError, websockets.WebSocketException, ValueError) as exc:
        out.append((False, f"WebSocket kommt nicht bis zu hbbs ({type(exc).__name__})"))
    except Exception as exc:  # gateway.Bad und Unerwartetes sollen die Seite nicht abbrechen
        out.append((False, f"WebSocket-Prüfung fehlgeschlagen ({type(exc).__name__})"))
    return out


async def dns(host: str, targets: list[str]) -> tuple[bool, str]:
    try:
        info = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return False, f"Der DNS-Server kennt {host} nicht"
    found = sorted({i[4][0] for i in info})
    ok = bool(found) and all(ip in targets for ip in found)
    text = f"DNS: {host} zeigt auf {', '.join(found)}"
    return ok, text if ok else f"{text}, müsste aber auf {' oder '.join(targets)} zeigen"
