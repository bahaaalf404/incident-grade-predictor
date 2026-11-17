import asyncio
import json
import socket

import pytest

from app.syslog_listener import SyslogServer, alert_from_message, parse_rfc5424

ALERT = {"incident_id": "inc-77", "category": "InitialAccess", "alert_count": 2}


def frame(body: str, sd: str = "-") -> bytes:
    return f"<134>1 2026-11-17T10:00:00Z siem-01 defender 4321 ALERT {sd} {body}".encode()


def test_parses_an_rfc5424_message_with_a_json_body():
    message = parse_rfc5424(frame(json.dumps(ALERT)))
    assert (message.facility, message.severity) == (16, 6)
    assert message.hostname == "siem-01" and message.app_name == "defender"
    payload, host = alert_from_message(frame(json.dumps(ALERT)))
    assert payload == ALERT and host == "siem-01"


def test_structured_data_with_brackets_inside_quotes_is_skipped():
    sd = '[origin@32473 note="a ] inside \\" quotes"][meta@32473 x="1"]'
    payload, _ = alert_from_message(frame(json.dumps(ALERT), sd))
    assert payload == ALERT


@pytest.mark.parametrize("bad", [
    b"plain text, not syslog",
    b"<134>Nov 17 10:00:00 host app: old BSD format",
    b"<999>1 2026-11-17T10:00:00Z h a p m - {}",
    b"<134>2 2026-11-17T10:00:00Z h a p m - {}",
    b"<134>1 2026-11-17T10:00:00Z h a p m [unclosed {}",
    b"<134>1 2026-11-17T10:00:00Z h a p m - not json",
    b"<134>1 2026-11-17T10:00:00Z h a p m - [1, 2, 3]",
    b"\xff\xfe\x00 not utf-8",
])
def test_bad_messages_are_refused(bad):
    with pytest.raises(ValueError):
        alert_from_message(bad)


def test_udp_and_tcp_delivery_end_to_end():
    """Send real syslog over the network to the listener: UDP, TCP length-framed and TCP line-framed."""
    received = []

    def handler(payload, host):
        received.append((payload["incident_id"], host))
        return "accepted"

    async def scenario():
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        server = SyslogServer("127.0.0.1", port, 65536, handler)
        await server.start()
        assert server.udp_running and server.tcp_running

        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.sendto(frame(json.dumps({**ALERT, "incident_id": "udp-1"})), ("127.0.0.1", port))
        udp.sendto(b"garbage", ("127.0.0.1", port))
        udp.close()

        _, writer = await asyncio.open_connection("127.0.0.1", port)
        one = frame(json.dumps({**ALERT, "incident_id": "tcp-1"}))
        writer.write(str(len(one)).encode() + b" " + one)
        writer.write(frame(json.dumps({**ALERT, "incident_id": "tcp-2"})) + b"\n")
        await writer.drain()
        writer.close()

        for _ in range(100):
            if server.accepted == 3 and server.rejected == 1:
                break
            await asyncio.sleep(0.05)
        status = server.status()
        await server.stop()
        return status

    status = asyncio.run(scenario())
    assert sorted(i for i, _ in received) == ["tcp-1", "tcp-2", "udp-1"]
    assert all(host == "siem-01" for _, host in received)
    assert status["received"] == 4 and status["accepted"] == 3 and status["rejected"] == 1
