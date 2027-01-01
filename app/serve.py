# SPDX-License-Identifier: AGPL-3.0-only
"""Startet den Server: nur TLS."""
import asyncio
import contextlib
import resource
import socket
import ssl
from collections import Counter

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from . import main
from .tls import CIPHERS, harden

PORT = 8443
IDLE_CHECK = 15
TLS_SECONDS = 10      # so lange darf der TLS-Aufbau dauern
TLS_WAITING = 500     # so viele Verbindungen dürfen gleichzeitig beim TLS-Aufbau sein
IDLE_WAITING = 150    # und so viele nach dem TLS-Aufbau ohne laufende Anfrage. Der Rest der 400 Plätze bleibt frei
ACCEPTS = 64          # neue Verbindungen pro Durchgang, damit dazwischen alte enden können
FILES = 4096          # offene Dateien. Docker gibt dem Prozess oft nur 1024


def oldest_of_busiest(waiting: list[tuple[object, str]]):
    """Wer weichen muss, wenn es voll ist: die älteste Verbindung der Adresse mit den meisten. So verdrängt
    ein einzelnes Gerät nur sich selbst. Eine feste Grenze pro Adresse gibt es nicht, denn hinter einem
    Reverse Proxy oder NAT kommen alle Clients von derselben."""
    busiest = Counter(ip for _, ip in waiting).most_common(1)[0][0]
    return next(item for item, ip in waiting if ip == busiest)


class Conn(socket.socket):
    door = None

    def close(self) -> None:
        if self.door:
            self.door.leave(self.fileno())
        super().close()


class Door(socket.socket):
    """Der offene Port. Begrenzt Verbindungen schon, bevor TLS steht, denn uvicorn sieht sie erst danach."""

    def __init__(self, host: str, port: int) -> None:
        super().__init__(socket.AF_INET, socket.SOCK_STREAM)
        self.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.bind((host, port))
        self.waiting: dict[int, tuple[Conn, str, asyncio.TimerHandle]] = {}  # älteste zuerst
        self.taken = 0

    def accept(self):
        loop = asyncio.get_running_loop()
        if self.taken >= ACCEPTS:
            raise BlockingIOError  # asyncio kommt im nächsten Durchgang wieder
        raw, addr = super().accept()
        if not self.taken:
            loop.call_soon(self._next_round)
        self.taken += 1
        conn = Conn(raw.family, raw.type, raw.proto, fileno=raw.detach())
        conn.door = self
        if len(self.waiting) >= TLS_WAITING:
            self._cut(oldest_of_busiest([(fd, ip) for fd, (_, ip, _) in self.waiting.items()]))
        fd = conn.fileno()
        self.waiting[fd] = conn, addr[0], loop.call_later(TLS_SECONDS, self._cut, fd)
        return conn, addr

    def _next_round(self) -> None:
        self.taken = 0

    def _cut(self, fd: int) -> None:
        if fd in self.waiting:
            conn = self.waiting[fd][0]
            self.leave(fd)
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)  # asyncio sieht das Ende und räumt selbst auf

    def leave(self, fd: int) -> None:
        """TLS steht oder die Verbindung ist zu: zählt nicht mehr als wartend."""
        if entry := self.waiting.pop(fd, None):
            entry[2].cancel()


class GuardedH11(H11Protocol):
    """Trennt Verbindungen, die offen bleiben, ohne eine Anfrage fertig zu senden (Slowloris)."""
    _timer = None
    _last = object()
    door = None
    alive: dict = {}  # HTTP-Verbindungen, älteste zuerst

    def connection_made(self, transport):
        super().connection_made(transport)
        self._timer = self.loop.call_later(IDLE_CHECK, self._check)
        if self.door:
            self.door.leave(transport.get_extra_info("socket").fileno())
        self.alive[self] = None
        if len(self.alive) > IDLE_WAITING:
            idle = [(p, p.client[0] if p.client else "") for p in self.alive if p.cycle is None or p.cycle.response_complete]
            if len(idle) > IDLE_WAITING:
                oldest_of_busiest(idle).transport.abort()

    def connection_lost(self, exc):
        self._timer.cancel()
        self.alive.pop(self, None)
        super().connection_lost(exc)

    def handle_websocket_upgrade(self, event):
        self.alive.pop(self, None)  # WebSockets haben eigene Grenzen, siehe main.ws_proxy
        super().handle_websocket_upgrade(event)

    def _check(self):
        if self.transport.is_closing() or self.transport.get_protocol() is not self:
            return  # geschlossen oder zu WebSocket gewechselt
        busy = self.cycle is not None and not self.cycle.response_complete
        if not busy and (self.cycle is None or self.cycle is self._last):
            self.transport.abort()
            return
        self._last = self.cycle
        self._timer = self.loop.call_later(IDLE_CHECK, self._check)


def by_name(sock, _name, _ctx):
    """Nutzt das hochgeladene Zertifikat. Den Servernamen prüft main.Gate am Host-Header, denn
    Reverse Proxys schicken hier oft gar keinen Namen mit."""
    if main.tls.expired():
        main.tls.load()  # sofort zurück zur internen CA, nicht erst beim stündlichen Aufräumen
    if main.tls.ctx:
        sock.context = main.tls.ctx


def build(app, tls_dir: str = "/tls", host: str = "0.0.0.0", port: int = PORT) -> uvicorn.Server:
    # 0.0.0.0 gilt nur im Container. Nach aussen veröffentlicht Docker genau einen Port.
    config = uvicorn.Config(
        app, host=host, port=port, http=GuardedH11, ws="websockets-sansio",
        ssl_certfile=f"{tls_dir}/server.crt", ssl_keyfile=f"{tls_dir}/server.key",
        ssl_ciphers=CIPHERS, loop="asyncio", access_log=False, log_level="warning", server_header=False, proxy_headers=False,
        limit_concurrency=400, timeout_keep_alive=20, timeout_graceful_shutdown=5,
        ws_max_size=main.WS_MAX, ws_max_queue=8, ws_per_message_deflate=False,
        ws_ping_interval=30, ws_ping_timeout=60)
    config.load()
    harden(config.ssl).sni_callback = by_name
    return uvicorn.Server(config)


def more_files() -> None:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = FILES if hard == resource.RLIM_INFINITY else min(FILES, hard)
    if soft != resource.RLIM_INFINITY and soft < want:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))


def run(server: uvicorn.Server) -> None:
    GuardedH11.door = Door(server.config.host, server.config.port)
    server.run(sockets=[GuardedH11.door])


if __name__ == "__main__":
    more_files()
    server = build(main.create_app())
    print(f"RustDesk Control Panel läuft: {main.cfg.public_url}", flush=True)
    run(server)
