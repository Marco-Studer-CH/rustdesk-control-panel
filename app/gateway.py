# SPDX-License-Identifier: AGPL-3.0-only
"""Übersetzt RustDesk-WebSockets für den freien hbbs.

Der freie hbbs nimmt Geräteanmeldungen nur über UDP und Online-Abfragen nur auf dem NAT-Port an.
Über WebSocket lehnt er beides ab. Das Control Panel nimmt sie über TLS an und spricht auf dem Server
UDP und TCP mit hbbs. Alles andere geht unverändert an dessen WebSocket-Port.

Feldnummern nach libs/hbb_common/protos/rendezvous.proto (RendezvousMessage).
"""
import asyncio
import base64
import contextlib
import logging
import socket
import time

import websockets

log = logging.getLogger("panel")
REGISTER_PEER, REGISTER_PEER_RES, PUNCH_HOLE, FETCH_LOCAL = 6, 7, 9, 12
REGISTER_PK, REGISTER_PK_RES, REQUEST_RELAY, ONLINE_REQ, ICE = 15, 16, 18, 23, 29
UUID_MISMATCH = 2
MAX_ID_MESSAGE = 64 * 1024  # gleiche Grenze wie hbbs
KEEPALIVE = 12  # hbbs hält ein Gerät 30 s lang für erreichbar
PING = 30
DEAD = 45
FIRST_RELAY = 10  # s: von aussen muss die erste, vermittelte Relay-Nachricht rasch kommen


class Bad(Exception):
    pass


class Refused(Bad):
    """Von aussen nicht erlaubt. Dem Client wird höchstens 'reply' geschickt."""

    def __init__(self, text: str, reply: bytes = b"") -> None:
        super().__init__(text)
        self.reply = reply


# ---------- Protobuf, nur das Nötige ----------

def _varint(data: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        if pos >= len(data) or shift > 63:
            raise Bad("varint")
        byte = data[pos]
        value |= (byte & 0x7F) << shift
        pos, shift = pos + 1, shift + 7
        if byte < 0x80:
            return value, pos


def fields(data: bytes, single: bool = False) -> dict[int, object]:
    """Felder einer Nachricht. single: Jedes darf nur einmal vorkommen.

    Bei mehrdeutigen Nachrichten könnte hbbs etwas anderes lesen als das, was hier geprüft wurde.
    Zahlen fester Länge kommen deshalb nie als bytes zurück, sonst gälten sie als Text.
    """
    out: dict[int, object] = {}
    pos = 0
    while pos < len(data):
        tag, pos = _varint(data, pos)
        kind = tag & 7
        if not 8 <= tag < 2**32 or single and tag >> 3 in out:
            raise Bad("feld")
        if kind == 0:
            out[tag >> 3], pos = _varint(data, pos)
            continue
        size = {1: 8, 5: 4}.get(kind)
        if kind == 2:
            size, pos = _varint(data, pos)
        if size is None or pos + size > len(data):
            raise Bad("feld")
        value = data[pos:pos + size]
        out[tag >> 3] = value if kind == 2 else int.from_bytes(value, "little")
        pos += size
    return out


def _num(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes(out + bytes([value]))


def blob(number: int, data: bytes) -> bytes:
    return _num(number << 3 | 2) + _num(len(data)) + data


def kind_of(data: bytes) -> tuple[int, bytes]:
    """Art und Inhalt einer RendezvousMessage. Sie enthält immer genau ein Feld."""
    found = list(fields(data, single=True).items())
    if len(found) != 1 or not isinstance(found[0][1], bytes):
        raise Bad("nicht genau eine Nachricht")
    return found[0]


def without(data: bytes, number: int) -> bytes:
    """Entfernt ein Feld aus dem Inhalt einer RendezvousMessage."""
    kind, body = kind_of(data)
    out, pos = b"", 0
    while pos < len(body):
        start = pos
        tag, pos = _varint(body, pos)
        if tag & 7 == 0:
            _, pos = _varint(body, pos)
        else:
            size = {1: 8, 5: 4}.get(tag & 7)
            if tag & 7 == 2:
                size, pos = _varint(body, pos)
            pos += size
        if tag >> 3 != number:
            out += body[start:pos]
    return blob(kind, out)


def frame(data: bytes) -> bytes:
    """Längenkopf von RustDesk für TCP (BytesCodec)."""
    n = len(data)
    size = 1 if n <= 0x3F else 2 if n <= 0x3FFF else 3 if n <= 0x3FFFFF else 4
    return (n << 2 | size - 1).to_bytes(size, "little") + data


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    head = await reader.readexactly(1)
    head += await reader.readexactly(head[0] & 3)
    size = int.from_bytes(head, "little") >> 2
    if size > MAX_ID_MESSAGE:
        raise Bad("zu gross")
    return await reader.readexactly(size)


# ---------- Verbindung zu hbbs ----------

def _gateway() -> str:
    """Standard-Gateway des Containers. Läuft hbbs im Host-Netz, antwortet er von dort."""
    with contextlib.suppress(OSError, ValueError, IndexError):
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                part = line.split()
                if part[1] == "00000000":
                    return socket.inet_ntoa(bytes.fromhex(part[2])[::-1])
    return ""


class Udp(asyncio.DatagramProtocol):
    def __init__(self, allowed: set[tuple[str, int]]) -> None:
        self.allowed = allowed
        self.queue: asyncio.Queue[bytes] = asyncio.Queue(64)

    def datagram_received(self, data, addr):
        if addr[:2] in self.allowed and not self.queue.full():
            self.queue.put_nowait(data)


class Hbbs:
    def __init__(self, target: str) -> None:
        self.ws = target
        host, _, port = target.rpartition(":")
        self.host, self.port = host, int(port) - 2 if port.isdigit() else 0

    async def udp(self) -> tuple[asyncio.DatagramTransport, Udp, tuple[str, int]]:
        loop = asyncio.get_running_loop()
        info = await loop.getaddrinfo(self.host, self.port, family=socket.AF_INET,
                                      type=socket.SOCK_DGRAM)
        addr = info[0][4][:2]
        # Nicht "connected": hbbs im Host-Netz antwortet von der Bridge-Adresse aus.
        transport, proto = await loop.create_datagram_endpoint(
            lambda: Udp({addr, (_gateway(), self.port)}), local_addr=("0.0.0.0", 0))
        return transport, proto, addr

    async def online(self, message: bytes) -> bytes:
        async with asyncio.timeout(5):
            reader, writer = await asyncio.open_connection(self.host, self.port - 1)
            try:
                writer.write(frame(message))
                await writer.drain()
                return await read_frame(reader)
            finally:
                writer.close()


# ---------- Geräteanmeldung ----------

def pk_result(code: int) -> bytes:
    return blob(REGISTER_PK_RES, b"\x08" + bytes([code]) if code else b"")


async def device(ws, first: bytes, hbbs: Hbbs, policy) -> None:
    """Hält ein Gerät bei hbbs angemeldet, solange seine WebSocket-Verbindung steht."""
    transport, proto, addr = await hbbs.udp()
    registration = b""
    heard = ponged = time.monotonic()
    confirmed = False

    async def register(message: bytes) -> None:
        nonlocal registration
        info = fields(kind_of(message)[1], single=True)
        did, uuid, pk = info.get(1, b""), info.get(2, b""), info.get(3, b"")
        if not all(isinstance(x, bytes) for x in (did, uuid, pk)) or not did or not uuid or not pk:
            raise Bad("RegisterPk")
        name, uid = did.decode("utf-8", "strict"), base64.b64encode(uuid).decode()
        policy.registering(name, uid)
        if not policy.owns(name, uid, pk):
            await ws.send_bytes(pk_result(UUID_MISMATCH))
            raise Bad("ID gehört zu einem anderen Gerät")
        policy.accepted()
        registration = message
        transport.sendto(message, addr)

    async def from_client() -> None:
        nonlocal ponged
        while (msg := await ws.receive())["type"] == "websocket.receive":
            data = msg.get("bytes") or b""
            ponged = time.monotonic()
            if not data:
                continue
            if len(data) > MAX_ID_MESSAGE:
                raise Bad("zu gross")
            if kind_of(data)[0] == REGISTER_PK:
                await register(data)

    async def from_hbbs() -> None:
        nonlocal heard, confirmed
        while True:
            data = await proto.queue.get()
            heard = time.monotonic()
            try:
                kind, value = kind_of(data)
                request_pk = kind == REGISTER_PEER_RES and fields(value).get(2)
            except Bad:
                continue
            if request_pk:  # hbbs wurde neu gestartet
                transport.sendto(registration, addr)
            elif kind == REGISTER_PK_RES:
                ok = not fields(value).get(1)
                if ok and confirmed:
                    continue
                confirmed = ok
                await ws.send_bytes(data)
                if ok:
                    beat()
            elif kind in (PUNCH_HOLE, FETCH_LOCAL, REQUEST_RELAY, ICE):
                policy.delivered(kind, fields(value))
                await ws.send_bytes(data)

    def beat() -> None:
        did = fields(kind_of(registration)[1])[1]
        transport.sendto(blob(REGISTER_PEER, blob(1, did)), addr)

    async def timers() -> None:
        last_ping = time.monotonic()
        while True:
            await asyncio.sleep(KEEPALIVE)
            now = time.monotonic()
            if now - heard > DEAD:
                raise Bad("hbbs antwortet nicht")
            if now - ponged > 3 * PING + KEEPALIVE:
                raise Bad("Client antwortet nicht")
            if confirmed:
                beat()
            if now - last_ping >= PING - 1:
                last_ping = now
                await ws.send_bytes(b"")  # leere Nachricht = Lebenszeichen im RustDesk-Protokoll

    try:
        await register(first)
        await race(from_client(), from_hbbs(), timers())
    finally:
        transport.close()


async def race(*coros) -> None:
    tasks = [asyncio.create_task(c) for c in coros]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


# ---------- Einstieg ----------

async def forward(ws, target: str, kind: str, ip: str, limit: int, first: bytes | None,
                  policy) -> None:
    """Reicht eine WebSocket-Verbindung unverändert weiter."""
    if first is None:
        # Relay: erst die erste Nachricht des Clients abwarten und prüfen, bevor eine
        # Upstream-Verbindung und ein Verbindungs-Slot belegt werden. Von aussen mit knapper
        # Frist, damit offen gehaltene Leerverbindungen nicht alle Slots dauerhaft belegen.
        await ws.accept()
        try:
            async with asyncio.timeout(FIRST_RELAY if policy.external else None):
                msg = await ws.receive()
        except TimeoutError:
            return
        if msg["type"] != "websocket.receive":
            return
        start = msg["bytes"] if msg.get("bytes") is not None else (msg.get("text") or "").encode()
        if len(start) > limit:
            raise Bad("zu gross")
        policy.relay(start)  # wirft Refused, wenn die Relay-Sitzung nicht vorher vermittelt wurde
        policy.accepted()
    else:
        start = policy.outgoing(first)
        policy.accepted()
    async with websockets.connect(
            f"ws://{target}/ws/{kind}", max_size=limit, max_queue=8, compression=None,
            ping_interval=None, open_timeout=10, close_timeout=2, proxy=None,
            additional_headers={"X-Real-IP": ip}) as up:
        await up.send(start)

        async def outward() -> None:
            async for msg in up:
                if first is not None and isinstance(msg, bytes):
                    policy.incoming(msg)
                await (ws.send_bytes(msg) if isinstance(msg, bytes) else ws.send_text(msg))

        async def inward() -> None:
            while (msg := await ws.receive())["type"] == "websocket.receive":
                data = msg["bytes"] if msg.get("bytes") is not None else msg["text"]
                if len(data) > limit:
                    raise Bad("zu gross")
                if first is not None:
                    data = policy.outgoing(data if isinstance(data, bytes) else b"")
                await up.send(data)
        await race(outward(), inward())


async def rendezvous(ws, hbbs: Hbbs, ip: str, policy) -> None:
    """/ws/id: Die erste Nachricht entscheidet, welchen Weg die Verbindung nimmt."""
    await ws.accept()
    async with asyncio.timeout(30):
        msg = await ws.receive()
    data = msg.get("bytes")
    if msg["type"] != "websocket.receive" or not data or len(data) > MAX_ID_MESSAGE:
        return
    kind, _ = kind_of(data)
    if kind == REGISTER_PK:
        await device(ws, data, hbbs, policy)
    elif kind == ONLINE_REQ:
        policy.outgoing(data)
        await ws.send_bytes(await hbbs.online(data))
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(5):
                await ws.receive()
    else:
        await forward(ws, hbbs.ws, "id", ip, MAX_ID_MESSAGE, data, policy)
