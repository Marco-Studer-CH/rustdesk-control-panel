# SPDX-License-Identifier: AGPL-3.0-only
"""Startet den Server: nur TLS."""
import ssl

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from . import main
from .tls import CIPHERS, harden

PORT = 8443
IDLE_CHECK = 15


class GuardedH11(H11Protocol):
    """Trennt Verbindungen, die offen bleiben, ohne eine Anfrage fertig zu senden (Slowloris)."""
    _timer = None
    _last = object()

    def connection_made(self, transport):
        super().connection_made(transport)
        self._timer = self.loop.call_later(IDLE_CHECK, self._check)

    def connection_lost(self, exc):
        self._timer.cancel()
        super().connection_lost(exc)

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
    if main.tls.ctx:
        sock.context = main.tls.ctx


def build(app, tls_dir: str = "/tls", host: str = "0.0.0.0", port: int = PORT) -> uvicorn.Server:
    # 0.0.0.0 gilt nur im Container. Nach aussen veröffentlicht Docker genau einen Port.
    config = uvicorn.Config(
        app, host=host, port=port, http=GuardedH11, ws="websockets-sansio",
        ssl_certfile=f"{tls_dir}/server.crt", ssl_keyfile=f"{tls_dir}/server.key",
        ssl_ciphers=CIPHERS, access_log=False, log_level="warning", server_header=False, proxy_headers=False,
        limit_concurrency=400, timeout_keep_alive=20, timeout_graceful_shutdown=5,
        ws_max_size=main.WS_MAX, ws_max_queue=8, ws_per_message_deflate=False,
        ws_ping_interval=30, ws_ping_timeout=60)
    config.load()
    harden(config.ssl).sni_callback = by_name
    return uvicorn.Server(config)


if __name__ == "__main__":
    server = build(main.create_app())
    print(f"RustDesk Control Panel läuft: {main.cfg.public_url}", flush=True)
    server.run()
