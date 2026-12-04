import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import hunt_io

ATTRIBUTE_UUID = "4f1d2b6e-2a51-4c3d-9a2f-6a7d3c9e1b20"
TEMPLATES = {
    "annotation": "5d8dc046-15a1-4ca3-a09f-ed4ede7c4487",
    "ip-port": "9f8cea74-16fe-4968-a2b4-026676949ac6",
    "dns-record": "f023c8f0-81ab-41f3-9f5d-fa597a34a9b9",
    "whois": "429faea1-34ff-47af-8a00-7c62d3be5a6a",
}


def _query(attribute_type, value, api_key=" fixture-key "):
    return json.dumps(
        {
            "attribute": {"type": attribute_type, "value": value, "uuid": ATTRIBUTE_UUID, "to_ids": True},
            "config": {"api_key": api_key},
        }
    )


def _response(data=None, status=200):
    return Mock(status_code=status, **{"json.return_value": {"ok": True, "data": data}})


def _objects(result):
    (original,) = result["results"]["Attribute"]
    assert original["uuid"] == ATTRIBUTE_UUID
    assert original["to_ids"] is True
    objects = result["results"]["Object"]
    for obj in objects:
        assert obj["template_uuid"] == TEMPLATES[obj["name"]]
        assert int(obj["template_version"]) > 0
        (reference,) = obj["ObjectReference"]
        assert reference["referenced_uuid"] == ATTRIBUTE_UUID
        assert reference["relationship_type"] == "describes"
        assert all(not field["to_ids"] for field in obj["Attribute"])
    return objects


def _observations(objects, profile_url):
    (annotation,) = (obj for obj in objects if obj["name"] == "annotation")
    fields = {attribute["object_relation"]: attribute for attribute in annotation["Attribute"]}
    assert fields["ref"]["value"] == profile_url
    assert all(field["disable_correlation"] for field in fields.values())
    return json.loads(fields["text"]["value"])


@pytest.mark.parametrize(
    ("attribute_type", "value", "normalized"),
    [("ip-src", "198.51.100.24", "198.51.100.24"), ("ip-dst", "2001:0DB8::0001", "2001:db8::1")],
)
def test_ip_v3_single_lookups(attribute_type, value, normalized):
    service = {
        "service.port": 443,
        "service.protocol": "tcp",
        "service.first_seen": "2026-03-20T10:00:00Z",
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
            "services": [dict(service, **{"service.port": port}) for port in range(443, 464)],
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
    objects = _objects(result)
    service_objects = [obj for obj in objects if obj["name"] == "ip-port"]
    assert len(service_objects) == 20
    fields = {attribute["object_relation"]: attribute for attribute in service_objects[0]["Attribute"]}
    assert fields["ip"]["value"] == normalized
    assert int(fields["dst-port"]["value"]) == 443
    assert fields["protocol"]["value"] == "tcp"
    assert fields["first-seen"]["value"] == "2026-03-20T10:00:00+00:00"
    assert fields["last-seen"]["value"] == "2026-03-22T10:00:00+00:00"
    assert service_objects[0]["first_seen"] == fields["first-seen"]["value"]
    assert service_objects[0]["last_seen"] == fields["last-seen"]["value"]
    observations = _observations(objects, f"https://app.hunt.io/ip/{normalized}")
    assert observations["timestamp"] == data["row"]["timestamp"]
    assert observations["timeframe_days"] == 45
    assert observations["asn.number"] == 64500
    assert observations["service_count"] == 21
    assert len(observations["services"]) == observations["service_limit"] == 20
    assert observations["services"][0] == {
        "service.port": 443,
        "service.protocol": "tcp",
        "service.first_seen": "2026-03-20T10:00:00Z",
        "service.last_seen": "2026-03-22T10:00:00Z",
        "malware.name": "Example family",
    }


def test_domain_v3_lookup_keeps_partial_observations():
    dns = {
        "a": ["198.51.100.24", "198.51.100.24", "2001:db8::1"],
        "aaaa": ["2001:0db8::1"],
        "mx": "10 Mail.Example.",
    }
    data = {
        "ok": True,
        "domain": "portal.xn--bcher-kva.example",
        "results": {
            "domain": {"apex_domain": "xn--bcher-kva.example", "dns": {**dns, "txt": ["ignored"]}},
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
    objects = _objects(result)
    (dns_object,) = (obj for obj in objects if obj["name"] == "dns-record")
    assert {field["object_relation"]: field["value"] for field in dns_object["Attribute"]} == {
        "queried-domain": data["domain"],
        "a-record": "198.51.100.24",
        "aaaa-record": "2001:db8::1",
        "mx-record": "mail.example",
    }
    (whois_object,) = (obj for obj in objects if obj["name"] == "whois")
    fields = {field["object_relation"]: field["value"] for field in whois_object["Attribute"]}
    assert set(fields) == {"domain", "registrar", "modification-date"}
    assert fields["domain"] == "xn--bcher-kva.example"
    assert fields["registrar"] == "Example registrar"
    assert fields["modification-date"].startswith("2026-02-11T00:00:00")
    assert _observations(objects, f'https://app.hunt.io/domain/{data["domain"]}') == {
        "apex_domain": "xn--bcher-kva.example",
        "dns": dns,
        "section_status": data["upstream"],
        "whois": {"UpdateDate": "2026-02-11", "DomainRegistrarName": "Example registrar"},
    }


def test_sparse_domain_data_stays_in_annotation():
    data = {
        "ok": True,
        "results": {"domain": {"dns": {"a": ["invalid-address"]}}, "whois": {"UpdateDate": "2026-02-11"}},
    }
    with patch.object(hunt_io.requests, "post", return_value=_response(data)):
        result = hunt_io.handler(_query("domain", "example.com"))
    objects = _objects(result)
    assert [obj["name"] for obj in objects] == ["annotation"]
    assert _observations(objects, "https://app.hunt.io/domain/example.com") == {
        "dns": {"a": ["invalid-address"]},
        "whois": {"UpdateDate": "2026-02-11"},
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
