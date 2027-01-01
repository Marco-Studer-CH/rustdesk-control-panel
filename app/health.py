# SPDX-License-Identifier: AGPL-3.0-only
"""Healthcheck im Container, nur über Loopback. Das Zertifikat wird deshalb nicht geprüft."""
import http.client
import os
import socket
import ssl
from urllib.parse import urlsplit

host = urlsplit(os.environ["PUBLIC_URL"]).hostname
ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
con = http.client.HTTPSConnection(host, timeout=4)
con.sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 8443), 4), server_hostname=host)
con.request("GET", "/healthz")
raise SystemExit(con.getresponse().status != 200)
