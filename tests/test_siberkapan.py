import json
from unittest.mock import MagicMock, patch

import requests

from misp_modules.modules.expansion import siberkapan

TARGET = "misp_modules.modules.expansion.siberkapan.requests.get"

LISTED = {
    "ip": "198.51.100.7",
    "score": 100,
    "country_code": "TR",
    "asn": "AS64500",
    "asn_org": "Example Networks",
    "first_seen": "2026-07-01T17:55:11",
    "last_seen": "2026-11-06T18:23:52",
    "report_count": 42,
    "sources": ["honeypot", "fail2ban"],
    "attack_types": ["honeypot_ssh", "fail2ban_ban"],
    "noise": {
        "noise_score": 60,
        "noise_class": "mass",
        "sensors": 2,
        "ports": 4056,
        "active_days": 87,
    },
    "siberkapan_url": "https://siberkapan.org/ip/198.51.100.7",
}


def _response(status, payload=None):
    response = MagicMock()
    response.status_code = status
    response.json.return_value = payload or {}
    return response


def _query(payload):
    return siberkapan.handler(json.dumps(payload))


def test_handler_without_query_returns_false():
    assert siberkapan.handler(False) is False


@patch(TARGET)
def test_listed_ip(mock_get):
    mock_get.return_value = _response(200, LISTED)
    result = _query({"attribute": {"type": "ip-src", "value": "198.51.100.7"}})
    values = result["results"][0]["values"]
    assert result["results"][0]["types"] == ["text"]
    assert values[0] == "SiberKapan threat score: 100/100"
    assert any(v.startswith("Background noise: 60/100 (mass scanning)") for v in values)
    assert "ASN: AS64500 Example Networks" in values
    assert "Details: https://siberkapan.org/ip/198.51.100.7" in values
    assert mock_get.call_args[0][0] == "https://siberkapan.org/api/v1/ip/198.51.100.7"


@patch(TARGET)
def test_ip_port_format_uses_ip_part(mock_get):
    mock_get.return_value = _response(200, LISTED)
    _query({"ip-dst|port": "198.51.100.7|22"})
    assert mock_get.call_args[0][0] == "https://siberkapan.org/api/v1/ip/198.51.100.7"


@patch(TARGET)
def test_unlisted_ip(mock_get):
    mock_get.return_value = _response(404)
    result = _query({"attribute": {"type": "ip-src", "value": "192.0.2.1"}})
    assert result["results"][0]["values"] == ["192.0.2.1 is not listed in SiberKapan"]


@patch(TARGET)
def test_unexpected_status_returns_error(mock_get):
    mock_get.return_value = _response(500)
    result = _query({"attribute": {"type": "ip-src", "value": "198.51.100.7"}})
    assert "error" in result
    assert "500" in result["error"]


@patch(TARGET)
def test_network_error_returns_error(mock_get):
    mock_get.side_effect = requests.ConnectionError("connection refused")
    result = _query({"attribute": {"type": "ip-src", "value": "198.51.100.7"}})
    assert "error" in result
    assert "unreachable" in result["error"]


def test_missing_value_returns_error():
    result = _query({"attribute": {"type": "ip-src"}})
    assert result["error"] == "Missing IP address, domain, hostname or URL"


def test_introspection_and_version():
    for attr_type in ("ip-src", "domain", "hostname", "domain|ip", "url"):
        assert attr_type in siberkapan.introspection()["input"]
    info = siberkapan.version()
    assert "expansion" in info["module-type"]
    assert info["config"] == []


@patch(TARGET)
def test_misp_expansion_returns_a_dated_annotation(mock_get):
    mock_get.return_value = _response(200, LISTED)
    attribute = {"type": "ip-src", "value": "198.51.100.7", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    result = _query({"attribute": attribute})
    (obj,) = result["results"]["Object"]
    assert obj["first_seen"] == "2026-07-01T17:55:11+00:00"
    assert obj["last_seen"] == "2026-11-06T18:23:52+00:00"
    assert obj["ObjectReference"][0]["referenced_uuid"] == attribute["uuid"]
    assert "SiberKapan threat score" in obj["Attribute"][0]["value"]


DOMAIN_TARGET_URL = "https://siberkapan.org/api/v1/domain"

DOMAIN_LISTED = {
    "query": "login.bank-example-support.test",
    "host": "login.bank-example-support.test",
    "listed": True,
    "matches": [
        {
            "indicator": "bank-example-support.test",
            "type": "domain",
            "match": "parent",
            "category": "PH",
            "category_desc": "Phishing",
            "criticality_level": 5,
            "source": "siberkapan",
            "first_seen": "2026-11-27T13:13:44.537909",
            "last_seen": "2026-11-27T13:14:54.280975",
            "dns_active": True,
        },
        {
            "indicator": "login.bank-example-support.test",
            "type": "domain",
            "match": "exact",
            "category": "BP",
            "category_desc": "Financial Phishing",
            "criticality_level": 4,
            "source": "usom",
            "first_seen": "2026-11-20T08:00:00",
            "last_seen": "2026-12-06T18:54:20",
            "dns_active": False,
        },
    ],
    "reference": "https://siberkapan.org/phishing-feed",
}

DOMAIN_UNLISTED = {"query": "example.com", "host": "example.com", "listed": False, "matches": []}


@patch(TARGET)
def test_listed_hostname(mock_get):
    mock_get.return_value = _response(200, DOMAIN_LISTED)
    result = _query({"attribute": {"type": "hostname", "value": "login.bank-example-support.test"}})
    values = result["results"][0]["values"]
    assert mock_get.call_args[0][0] == DOMAIN_TARGET_URL
    assert mock_get.call_args[1]["params"] == {"q": "login.bank-example-support.test"}
    assert values[0].startswith("bank-example-support.test (parent domain match): Phishing, criticality level 5")
    assert "source: SiberKapan detection" in values[0]
    assert "DNS active" in values[0]
    assert "source: USOM (Turkish national CERT)" in values[1]
    assert "(exact match): Financial Phishing" in values[1]
    assert values[-1] == "Details: https://siberkapan.org/phishing-feed"


@patch(TARGET)
def test_url_sends_only_the_hostname(mock_get):
    mock_get.return_value = _response(200, DOMAIN_UNLISTED)
    url = "https://user:secret@Login.Bank-Example-Support.test:8443/signin?token=abc#x"
    result = _query({"attribute": {"type": "url", "value": url}})
    assert mock_get.call_args[1]["params"] == {"q": "login.bank-example-support.test"}
    assert result["results"][0]["values"] == ["login.bank-example-support.test is not listed in SiberKapan"]


@patch(TARGET)
def test_domain_ip_uses_domain_part(mock_get):
    mock_get.return_value = _response(200, DOMAIN_UNLISTED)
    _query({"domain|ip": "example.com|192.0.2.1"})
    assert mock_get.call_args[1]["params"] == {"q": "example.com"}


@patch(TARGET)
def test_unlisted_domain(mock_get):
    mock_get.return_value = _response(200, DOMAIN_UNLISTED)
    result = _query({"attribute": {"type": "domain", "value": "example.com"}})
    assert result["results"][0]["values"] == ["example.com is not listed in SiberKapan"]


@patch(TARGET)
def test_invalid_domain_returns_error(mock_get):
    mock_get.return_value = _response(400)
    result = _query({"attribute": {"type": "domain", "value": "not a domain"}})
    assert "error" in result
    assert "could not parse" in result["error"]


@patch(TARGET)
def test_domain_expansion_uses_widest_observation_window(mock_get):
    mock_get.return_value = _response(200, DOMAIN_LISTED)
    attribute = {
        "type": "domain",
        "value": "login.bank-example-support.test",
        "uuid": "4b0c2f7e-2d1c-4f8a-9a3e-0e5d6c7b8a91",
    }
    result = _query({"attribute": attribute})
    (obj,) = result["results"]["Object"]
    assert obj["first_seen"] == "2026-11-20T08:00:00+00:00"
    assert obj["last_seen"] == "2026-12-06T18:54:20+00:00"
    assert obj["ObjectReference"][0]["referenced_uuid"] == attribute["uuid"]


@patch(TARGET)
def test_url_without_hostname_returns_error(mock_get):
    result = _query({"attribute": {"type": "url", "value": "https:///no-host"}})
    assert "error" in result
    mock_get.assert_not_called()
