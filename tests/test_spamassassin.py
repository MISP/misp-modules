import base64
import io
import json
import socketserver
from threading import Thread
from unittest.mock import patch

import pytest

from misp_modules.modules.expansion import spamassassin

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
MESSAGE = b"From: test@example.org\r\nSubject: benign test\r\n\r\nTest message body."


def query(data=MESSAGE, **fields):
    return json.dumps(
        {
            "attribute": {
                "type": "attachment",
                "value": "notice.eml",
                "uuid": UUID,
                "data": base64.b64encode(data).decode(),
                **fields,
            }
        }
    )


def reply(report=b"Example rule report", spam=b"False ; -0.5 / 5.0"):
    return (
        b"SPAMD/1.1 0 EX_OK\r\nContent-length: "
        + str(len(report)).encode()
        + b"\r\nSpam: "
        + spam
        + b"\r\n\r\n"
        + report
    )


def test_spamd_round_trip_preserves_score_report_original_and_dates(monkeypatch):
    received = []

    class FakeSpamd(socketserver.StreamRequestHandler):
        def handle(self):
            command = self.rfile.readline()
            content_length = int(self.rfile.readline().partition(b":")[2])
            self.rfile.readline()
            received.append((command, self.rfile.read(content_length)))
            self.wfile.write(reply())

    with socketserver.TCPServer(("127.0.0.1", 0), FakeSpamd) as server:
        server.timeout = 3
        monkeypatch.setenv("MISP_SPAMD_HOST", "127.0.0.1")
        monkeypatch.setenv("MISP_SPAMD_PORT", str(server.server_address[1]))
        thread = Thread(target=server.handle_request, daemon=True)
        thread.start()
        result = spamassassin.handler(query(first_seen="2026-03-04", last_seen="2026-03-05"))
        thread.join(timeout=3)
    assert received == [(b"REPORT SPAMC/1.5\r\n", MESSAGE)]
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "annotation" and obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert obj["first_seen"] == "2026-03-04T00:00:00+00:00" and obj["last_seen"] == "2026-03-05T00:00:00+00:00"
    data = json.loads(obj["Attribute"][0]["value"])
    assert data == {"is_spam": False, "score": -0.5, "threshold": 5.0, "report": "Example rule report"}
    assert base64.b64decode(result["results"]["Attribute"][0]["data"]) == MESSAGE


@pytest.mark.parametrize("data", [b"SPAMD/1.1 75 EX_TEMPFAIL\r\n", reply(spam=b"Invalid"), reply()[:-3]])
def test_invalid_and_partial_reports_are_rejected(data):
    with pytest.raises(spamassassin.SpamAssassinError):
        spamassassin._response(io.BytesIO(data))


def test_invalid_email_prevents_network_request():
    with patch.object(spamassassin.socket, "create_connection") as create:
        assert "RFC 5322" in spamassassin.handler(query(b"arbitrary attachment"))["error"]
    create.assert_not_called()


def test_timeout_does_not_expose_connection_details():
    with patch.object(spamassassin.socket, "create_connection", side_effect=TimeoutError("server details")):
        assert spamassassin.handler(query()) == {"error": "The SpamAssassin daemon could not be reached or timed out."}
