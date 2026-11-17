"""Syslog listener: receives alerts the way a SIEM connector does.

Format: RFC 5424 syslog with a JSON body, over UDP and TCP.
TCP framing follows RFC 6587: either "LENGTH SPACE MESSAGE" or one message per line.

The listener only parses fields. It never interprets free text, so there is no text
modelling (NLP) anywhere in this path.
"""
import asyncio
import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from .db import utcnow

log = logging.getLogger("igp.syslog")

_HEADER = re.compile(r"<(\d{1,3})>(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+) ?")
MAX_TCP_CLIENTS = 20
TCP_IDLE_SECONDS = 30
QUEUE_SIZE = 1000


@dataclass(frozen=True)
class SyslogMessage:
    facility: int
    severity: int
    timestamp: str
    hostname: str
    app_name: str
    procid: str
    msgid: str
    structured_data: str
    body: str


def _skip_structured_data(text: str) -> int:
    """Return the index just after the STRUCTURED-DATA part at the start of text."""
    if text.startswith("-"):
        return 1
    i = 0
    while i < len(text) and text[i] == "[":
        j = i + 1
        in_quotes = False
        while j < len(text):
            ch = text[j]
            if in_quotes:
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    in_quotes = False
            elif ch == '"':
                in_quotes = True
            elif ch == "]":
                break
            j += 1
        if j >= len(text):
            raise ValueError("structured data is not closed")
        i = j + 1
    if i == 0:
        raise ValueError("structured data is missing")
    return i


def parse_rfc5424(data: bytes) -> SyslogMessage:
    """Split one RFC 5424 message into its parts. Raises ValueError if it is not valid."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("message is not UTF-8") from None
    match = _HEADER.match(text)
    if not match:
        raise ValueError("not an RFC 5424 message")
    pri, version = int(match.group(1)), int(match.group(2))
    if pri > 191:
        raise ValueError("priority value out of range")
    if version != 1:
        raise ValueError("unsupported syslog version")
    rest = text[match.end():]
    sd_end = _skip_structured_data(rest)
    body = rest[sd_end:]
    if body.startswith(" "):
        body = body[1:]
    return SyslogMessage(
        facility=pri >> 3, severity=pri & 7,
        timestamp=match.group(3), hostname=match.group(4), app_name=match.group(5),
        procid=match.group(6), msgid=match.group(7),
        structured_data=rest[:sd_end], body=body.lstrip("﻿").strip(),
    )


def alert_from_message(data: bytes) -> tuple[dict, str]:
    """Return (alert fields, sending host) from one syslog message."""
    message = parse_rfc5424(data)
    try:
        payload = json.loads(message.body)
    except json.JSONDecodeError:
        raise ValueError("message body is not JSON") from None
    if not isinstance(payload, dict):
        raise ValueError("message body is not a JSON object")
    return payload, message.hostname


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: "SyslogServer"):
        self.server = server

    def datagram_received(self, data: bytes, addr) -> None:
        self.server.submit(data)


class SyslogServer:
    def __init__(self, host: str, port: int, max_bytes: int, handler: Callable[[dict, str], str]):
        self.host, self.port, self.max_bytes = host, port, max_bytes
        self.handler = handler
        self.udp_running = False
        self.tcp_running = False
        self.received = 0
        self.accepted = 0
        self.duplicates = 0
        self.rejected = 0
        self.dropped = 0
        self.last_received_at: datetime | None = None
        self.last_error = ""
        self._queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=QUEUE_SIZE)
        self._worker: asyncio.Task | None = None
        self._udp_transport: asyncio.DatagramTransport | None = None
        self._tcp_server: asyncio.Server | None = None
        self._tcp_clients = 0

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._worker = asyncio.create_task(self._work())
        try:
            self._udp_transport, _ = await loop.create_datagram_endpoint(
                lambda: _UdpProtocol(self), local_addr=(self.host, self.port))
            self.udp_running = True
        except OSError as exc:
            self.last_error = f"UDP could not start: {exc}"
            log.error(self.last_error)
        try:
            self._tcp_server = await asyncio.start_server(
                self._tcp_client, self.host, self.port, limit=self.max_bytes)
            self.tcp_running = True
        except OSError as exc:
            self.last_error = f"TCP could not start: {exc}"
            log.error(self.last_error)

    async def stop(self) -> None:
        if self._udp_transport:
            self._udp_transport.close()
        if self._tcp_server:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
        if self._worker:
            self._worker.cancel()
        self.udp_running = self.tcp_running = False

    def submit(self, data: bytes) -> None:
        """Queue one raw message. Messages are dropped, not buffered without limit, under flood."""
        self.received += 1
        self.last_received_at = utcnow()
        if len(data) > self.max_bytes:
            self.rejected += 1
            self.last_error = "message too large"
            return
        try:
            self._queue.put_nowait(data)
        except asyncio.QueueFull:
            self.dropped += 1

    async def _work(self) -> None:
        while True:
            data = await self._queue.get()
            try:
                payload, host = alert_from_message(data)
                outcome = await asyncio.to_thread(self.handler, payload, host)
                if outcome == "duplicate":
                    self.duplicates += 1
                else:
                    self.accepted += 1
            except ValueError as exc:
                self.rejected += 1
                self.last_error = str(exc)[:200]
            except Exception:  # keep the listener alive whatever one message does
                self.rejected += 1
                self.last_error = "internal error while storing an alert"
                log.exception("syslog message failed")

    async def _tcp_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._tcp_clients >= MAX_TCP_CLIENTS:
            writer.close()
            return
        self._tcp_clients += 1
        try:
            while True:
                first = await asyncio.wait_for(reader.read(1), TCP_IDLE_SECONDS)
                if not first:
                    break
                if first in (b"\n", b"\r"):  # empty line between messages
                    continue
                if first.isdigit():  # octet counting: "LENGTH SPACE MESSAGE"
                    digits = first
                    while True:
                        ch = await asyncio.wait_for(reader.readexactly(1), TCP_IDLE_SECONDS)
                        if ch == b" ":
                            break
                        if not ch.isdigit() or len(digits) > 7:
                            raise ValueError("bad frame length")
                        digits += ch
                    length = int(digits)
                    if length > self.max_bytes:
                        raise ValueError("frame too large")
                    data = await asyncio.wait_for(reader.readexactly(length), TCP_IDLE_SECONDS)
                else:  # one message per line
                    line = await asyncio.wait_for(reader.readuntil(b"\n"), TCP_IDLE_SECONDS)
                    data = first + line.rstrip(b"\r\n")
                if data.strip():
                    self.submit(data)
        except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                ConnectionError, ValueError):
            pass
        finally:
            self._tcp_clients -= 1
            writer.close()

    def status(self) -> dict:
        return {
            "host": self.host, "port": self.port,
            "udp_running": self.udp_running, "tcp_running": self.tcp_running,
            "received": self.received, "accepted": self.accepted,
            "duplicates": self.duplicates, "rejected": self.rejected, "dropped": self.dropped,
            "last_received_at": self.last_received_at.isoformat() + "Z" if self.last_received_at else None,
            "last_error": self.last_error,
        }
