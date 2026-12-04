import json
from unittest.mock import Mock, patch

from misp_modules.modules.expansion import flowtriq


def test_native_reputation_dates_preserve_other_enrichment_results():
    source = {"type": "ip-dst", "value": "192.0.2.1", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    request = {"attribute": source, "config": {"api_key": "test-key"}}
    reply = Mock(status_code=200)
    reply.json.return_value = {
        "ok": True,
        "found": True,
        "reputation": {"first_seen": "2024-01-01", "last_seen": "2024-02-01", "asn": 64500},
        "related_ips": {"192.0.2.2": 1},
    }
    with patch.object(flowtriq.requests, "post", return_value=reply):
        result = flowtriq.handler(json.dumps(request))
    (report,) = result["results"]["Object"]
    assert report["first_seen"] == "2024-01-01T00:00:00+00:00"
    assert report["last_seen"] == "2024-02-01T00:00:00+00:00"
    assert report["ObjectReference"][0]["referenced_uuid"] == source["uuid"]
    attrs = result["results"]["Attribute"]
    assert any(attr["type"] == "AS" for attr in attrs)
    pivot = next(attr for attr in attrs if attr["type"] == "ip-src")
    assert pivot["Tag"][0]["name"] == "flowtriq:related-attacker"
