import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.expansion import eclecticiq

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
BASE = "https://cti.example.org"


def query(kind="ip-dst", value="2001:db8::1", **config):
    return json.dumps(
        {"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": {"apikey": "test-key", **config}}
    )


def reply(rows, status=200):
    return Mock(status_code=status, json=Mock(return_value={"data": rows, "count": len(rows)}))


def test_exact_lookup_filters_type_and_returns_entity_context(monkeypatch):
    monkeypatch.setenv("MISP_ECLECTICIQ_URL", BASE)
    candidates = [
        {"id": 7, "type": "host", "value": "2001:db8::1"},
        {"id": 8, "type": "ipv6", "value": "2001:db8::2"},
        {"id": 9, "type": "ipv6", "value": "2001:0db8::1", "meta": {"first_seen": 1700000000, "last_seen": 1700000010}},
    ]
    entities = [
        {
            "id": "30b582d8-7a7e-4b6a-9f22-77656e72bb3b",
            "data": {"type": "indicator", "title": "Related"},
            "meta": {"estimated_threat_start_time": "2023-08-01T10:00:00Z"},
            "sources": ["https://example.net/not-a-credential-destination"],
        }
    ]
    with patch.object(eclecticiq.requests, "get", side_effect=[reply(candidates), reply(entities)]) as get:
        result = eclecticiq.handler(query())["results"]
    assert get.call_count == 2
    assert get.call_args_list[0].kwargs["params"]["filter[type]"] == "ipv6"
    assert get.call_args_list[1].kwargs["params"]["filter[observables]"] == "9"
    assert all(call.args[0].startswith(BASE) and not call.kwargs["allow_redirects"] for call in get.call_args_list)
    observed, entity = result["Object"]
    assert observed["first_seen"] == "2023-11-14T22:13:20+00:00"
    assert observed["last_seen"] == "2023-11-14T22:13:30+00:00"
    assert "first_seen" not in entity
    assert entity["ObjectReference"][0]["referenced_uuid"] == observed["uuid"]


def test_empty_match_and_error(monkeypatch):
    monkeypatch.setenv("MISP_ECLECTICIQ_URL", BASE)
    with patch.object(eclecticiq.requests, "get") as get:
        get.return_value = reply([])
        report = eclecticiq.handler(query())["results"]["Object"][0]
        assert report["name"] == "annotation" and "last_seen" not in report
        get.side_effect = requests.Timeout("test-key")
        assert "test-key" not in eclecticiq.handler(query())["error"]


def test_invalid_limits_and_values_do_not_send_requests(monkeypatch):
    monkeypatch.setenv("MISP_ECLECTICIQ_URL", BASE)
    with patch.object(eclecticiq.requests, "get") as get:
        assert "max_results" in eclecticiq.handler(query(max_results=26))["error"]
        assert "valid DNS name" in eclecticiq.handler(query("hostname", "path/example"))["error"]
        assert "Invalid SHA256" in eclecticiq.handler(query("sha256", "Z" * 64))["error"]
    get.assert_not_called()


def test_native_sighting_entity_keeps_its_point_observation(monkeypatch):
    monkeypatch.setenv("MISP_ECLECTICIQ_URL", BASE)
    candidates = [{"id": 9, "type": "ipv6", "value": "2001:db8::1"}]
    entities = [
        {
            "id": "30b582d8-7a7e-4b6a-9f22-77656e72bb3b",
            "data": {"type": "eclecticiq-sighting", "timestamp": "2023-08-01T10:00:00Z"},
        }
    ]
    with patch.object(eclecticiq.requests, "get", side_effect=[reply(candidates), reply(entities)]):
        observed, sighting = eclecticiq.handler(query())["results"]["Object"]
    assert sighting["first_seen"] == sighting["last_seen"] == "2023-08-01T10:00:00+00:00"
    assert "first_seen" not in observed
