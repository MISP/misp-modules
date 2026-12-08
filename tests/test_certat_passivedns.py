import json
import socketserver
import threading
from unittest.mock import patch

from misp_modules.modules.expansion import certat_passivedns as certat

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
RECORD = """% CERT.at Passive DNS

rr-name: example.org.
rr-type: A
rr-address: 192.0.2.1
count-requested: 4
seen-first: 2026-03-01 09:00:00
seen-last: 2026-03-04 10:30:00

% Returning 1 elements
"""


def query(kind="domain", value="Example.Org.", **config):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": config})


def test_socket_request_and_dated_objects(monkeypatch):
    queries = []

    class Service(socketserver.StreamRequestHandler):
        def handle(self):
            queries.append(self.rfile.readline())
            self.wfile.write(RECORD.replace("\n", "\r\n").encode())

    with socketserver.TCPServer(("127.0.0.1", 0), Service) as server:
        monkeypatch.setattr(certat, "HOST", "127.0.0.1")
        monkeypatch.setattr(certat, "PORT", server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            result = certat.handler(query(limit=5))["results"]
        finally:
            server.shutdown()
            thread.join(timeout=2)
    assert queries == [b"  --limit 5 example.org\r\n"]
    (obj,) = result["Object"]
    assert obj["name"] == "passive-dns" and obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert obj["first_seen"] == "2026-03-01T09:00:00+00:00"
    assert obj["last_seen"] == "2026-03-04T10:30:00+00:00"


def test_reverse_checks_address_and_owner():
    ownerless = RECORD.replace("rr-name: example.org.\n", "")
    mismatched = RECORD.replace("192.0.2.1", "192.0.2.2")
    wildcard_record = RECORD.replace("rr-name: example.org.", "rr-owner: *.Example.Org.")
    records = "\n\n".join((ownerless, mismatched, RECORD, wildcard_record))
    with patch.object(certat, "_query", return_value=records) as get:
        result = certat.handler(query("ip-dst", "192.0.2.1"))["results"]
    get.assert_called_once_with("192.0.2.1", 100)
    ordinary, wildcard = result["Object"]
    assert [a["value"] for a in ordinary["Attribute"] if a["object_relation"] == "rrname"] == ["example.org"]
    assert [a["value"] for a in wildcard["Attribute"] if a["object_relation"] == "rrname"] == ["*.example.org"]
    assert wildcard["ObjectReference"][0]["referenced_uuid"] == UUID
    assert wildcard["first_seen"] == "2026-03-01T09:00:00+00:00"
    assert wildcard["last_seen"] == "2026-03-04T10:30:00+00:00"


def test_soa_mapping_preserves_rdata():
    record = """rr-name: example.org
rr-type: SOA
rr-primary: ns.example.org.
rr-hostmaster: hostmaster.example.org.
rr-serial: 40
rr-refresh: 3600
rr-retry: 7200
rr-expire: 86400
rr-minimum: 600
"""
    with patch.object(certat, "_query", return_value=record):
        obj = certat.handler(query())["results"]["Object"][0]
    assert any(a["value"] == "ns.example.org. hostmaster.example.org. 40 3600 7200 86400 600" for a in obj["Attribute"])


def test_empty_and_unavailable_service():
    with patch.object(certat, "_query") as get:
        get.return_value = "% no match\n% returning 0 elements"
        assert certat.handler(query())["results"]["Object"] == []
        get.return_value = "% unauthorized client"
        assert "unrecognized" in certat.handler(query())["error"]
        get.side_effect = TimeoutError
        assert "CERT.at authorization" in certat.handler(query())["error"]
        get.reset_mock()
        assert "valid DNS name" in certat.handler(query(value="example.org\r\nquery"))["error"]
        assert "valid DNS name" in certat.handler(query(value="*.example.org"))["error"]
        get.assert_not_called()
