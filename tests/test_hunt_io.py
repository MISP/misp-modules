import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import hunt_io

ATTRIBUTE_UUID = "4f1d2b6e-2a51-4c3d-9a2f-6a7d3c9e1b20"


def _query(attribute_type, value, api_key=" fixture-key "):
    return json.dumps(
        {
            "attribute": {"type": attribute_type, "value": value, "uuid": ATTRIBUTE_UUID, "to_ids": True},
            "config": {"api_key": api_key},
        }
    )


def _response(data=None, status=200):
    return Mock(status_code=status, **{"json.return_value": {"ok": True, "data": data}})


def _observations(result, profile_url):
    assert result["results"]["Attribute"][0]["uuid"] == ATTRIBUTE_UUID
    assert result["results"]["Attribute"][0]["to_ids"] is True
    (annotation,) = result["results"]["Object"]
    assert annotation["name"] == "annotation"
    (reference,) = annotation["ObjectReference"]
    assert reference["referenced_uuid"] == ATTRIBUTE_UUID
    assert reference["relationship_type"] == "describes"
    fields = {attribute["object_relation"]: attribute for attribute in annotation["Attribute"]}
    assert fields["ref"]["value"] == profile_url
    assert all(not field["to_ids"] and field["disable_correlation"] for field in fields.values())
    return json.loads(fields["text"]["value"])


@pytest.mark.parametrize(
    ("attribute_type", "value", "normalized"),
    [("ip-src", "198.51.100.24", "198.51.100.24"), ("ip-dst", "2001:0DB8::0001", "2001:db8::1")],
)
def test_ip_v3_single_lookups(attribute_type, value, normalized):
    service = {
        "service.port": 443,
        "service.last_seen": "2026-03-22T10:00:00Z",
        "malware.name": "Example family",
        "http.body.content": "Raw service content",
    }
    data = {
        "ok": True,
        "ip": normalized,
        "timeframeDays": 45,
        "row": {
            "ip": normalized,
            "asn.number": 64500,
            "timestamp": "2026-03-24T12:00:00Z",
            "services": [service] * 21,
        },
    }
    with patch.object(hunt_io.requests, "post", return_value=_response(data)) as post:
        result = hunt_io.handler(_query(attribute_type, value))
    post.assert_called_once_with(
        "https://a.hunt.io/enrichment/ip",
        headers={"Authorization": "Bearer fixture-key"},
        json={"ip": normalized},
        timeout=(5, 25),
        allow_redirects=False,
    )
    observations = _observations(result, f"https://app.hunt.io/ip/{normalized}")
    assert observations["timestamp"] == data["row"]["timestamp"]
    assert observations["timeframe_days"] == 45
    assert observations["asn.number"] == 64500
    assert observations["service_count"] == 21
    assert len(observations["services"]) == observations["service_limit"] == 20
    assert observations["services"][0] == {
        "service.port": 443,
        "service.last_seen": "2026-03-22T10:00:00Z",
        "malware.name": "Example family",
    }


def test_domain_v3_lookup_keeps_partial_observations():
    data = {
        "ok": True,
        "domain": "portal.xn--bcher-kva.example",
        "results": {
            "domain": {"apex_domain": "xn--bcher-kva.example", "dns": {"a": ["198.51.100.24"], "txt": ["ignored"]}},
            "tags": {"error": "Provider error detail"},
            "whois": {
                "UpdateDate": "2026-02-11",
                "DomainRegistrarName": "Example registrar",
                "RegistrantEmail": "contact@example.com",
            },
        },
        "upstream": {"domain": 200, "tags": 503, "whois": 200},
    }
    with patch.object(hunt_io.requests, "post", return_value=_response(data)) as post:
        result = hunt_io.handler(_query("hostname", "Portal.Bücher.Example."))
    post.assert_called_once_with(
        "https://a.hunt.io/enrichment/domain",
        headers={"Authorization": "Bearer fixture-key"},
        json={"domain": data["domain"], "include": ["domain", "tags", "whois"]},
        timeout=(5, 25),
        allow_redirects=False,
    )
    assert _observations(result, f'https://app.hunt.io/domain/{data["domain"]}') == {
        "apex_domain": "xn--bcher-kva.example",
        "dns": {"a": ["198.51.100.24"]},
        "section_status": data["upstream"],
        "whois": {"UpdateDate": "2026-02-11", "DomainRegistrarName": "Example registrar"},
    }


@pytest.mark.parametrize(
    ("attribute_type", "value", "api_key"),
    [
        ("ip-src", "192.0.2.0/24", "fixture-key"),
        ("ip-dst", "fe80::1%eth0", "fixture-key"),
        ("hostname", "https://example.com/", "fixture-key"),
        ("domain", "example.com..", "fixture-key"),
        ("domain", "192.0.2.1", "fixture-key"),
        ("url", "https://example.com/", "fixture-key"),
        ("domain", "example.com", ""),
    ],
)
def test_invalid_input_never_calls_hunt(attribute_type, value, api_key):
    with patch.object(hunt_io.requests, "post") as post:
        assert "error" in hunt_io.handler(_query(attribute_type, value, api_key))
    post.assert_not_called()


@pytest.mark.parametrize("status", [302, 401, 403, 429, 503])
def test_http_errors_do_not_expose_provider_bodies(status):
    with patch.object(hunt_io.requests, "post", return_value=_response("fixture-key", status)):
        result = hunt_io.handler(_query("ip-src", "198.51.100.24"))
    assert f"HTTP {status}" in result["error"]
    assert "fixture-key" not in result["error"]


def test_timeout_does_not_expose_request_details():
    with patch.object(hunt_io.requests, "post", side_effect=requests.Timeout("fixture-key")):
        result = hunt_io.handler(_query("ip-src", "198.51.100.24"))
    assert result == {"error": "The Hunt.io request failed or timed out."}


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"ok": True, "row": None}, "no observations"),
        ({"ok": True, "row": []}, "invalid IP lookup result"),
        ({"ok": False, "error": "fixture-key"}, "unsuccessful or unexpected response"),
    ],
)
def test_empty_and_malformed_ip_responses(data, message):
    with patch.object(hunt_io.requests, "post", return_value=_response(data)):
        result = hunt_io.handler(_query("ip-src", "198.51.100.24"))
    assert message in result["error"]
    assert "fixture-key" not in result["error"]
