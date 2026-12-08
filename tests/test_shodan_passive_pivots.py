import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import shodan

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="example.org", kind="domain", **config):
    return json.dumps(
        {"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": {"apikey": "sample-key", **config}}
    )


@pytest.mark.parametrize("mode", ["dns", "dns_history"])
def test_domain_records_preserve_wildcard_owners_dates_and_page(mode):
    client = Mock()
    client.dns.domain_info.return_value = {
        "domain": "example.org",
        "data": [
            {
                "subdomain": "abc",
                "type": "A",
                "value": "192.0.2.1",
                "first_seen": "2026-03-04",
                "last_seen": "2026-03-06",
            },
            {
                "subdomain": "*.Auth.Corp",
                "type": "CNAME",
                "value": "target.example.net",
                "first_seen": "2026-03-05",
                "last_seen": "2026-03-07",
            },
        ],
    }
    with patch.object(shodan.shodan, "Shodan", return_value=client):
        result = shodan.handler(query("Example.org.", mode=mode, page="2"))
    client.dns.domain_info.assert_called_once_with("example.org", history=mode == "dns_history", page=2)
    obj, wildcard = result["results"]["Object"]
    assert obj["name"] == "passive-dns"
    assert obj["first_seen"] == "2026-03-04T00:00:00+00:00" and obj["last_seen"] == "2026-03-06T00:00:00+00:00"
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    fields = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert fields["rrname"] == "abc.example.org" and fields["rdata"] == "192.0.2.1"
    assert wildcard["name"] == "passive-dns"
    assert wildcard["first_seen"] == "2026-03-05T00:00:00+00:00"
    assert wildcard["last_seen"] == "2026-03-07T00:00:00+00:00"
    assert wildcard["ObjectReference"][0]["referenced_uuid"] == UUID
    wildcard_fields = {a["object_relation"]: a["value"] for a in wildcard["Attribute"]}
    assert wildcard_fields["rrname"] == "*.auth.corp.example.org"
    assert wildcard_fields["rdata"] == "target.example.net"


def test_wildcard_lookup_input_is_rejected():
    client = Mock()
    with patch.object(shodan.shodan, "Shodan", return_value=client):
        assert "error" in shodan.handler(query("*.example.org"))
    client.dns.domain_info.assert_not_called()


def test_host_history_does_not_assign_current_host_time_to_historical_service():
    client = Mock()
    client.host.return_value = {
        "ip_str": "192.0.2.1",
        "last_update": "2026-03-06",
        "data": [
            {"port": 443, "transport": "tcp", "timestamp": "2025-01-03T08:03:00.000000"},
            {"port": 80, "transport": "tcp", "timestamp": "2025-01-05T07:07:00.000000"},
        ],
    }
    with patch.object(shodan.shodan, "Shodan", return_value=client):
        result = shodan.handler(query("192.0.2.1", "ip-dst", mode="host_history", max_results=1))
    client.host.assert_called_once_with("192.0.2.1", history=True)
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "ip-port" and obj["last_seen"] == "2025-01-03T08:03:00+00:00"
    assert obj["first_seen"] == obj["last_seen"]


def test_forward_and_reverse_dns_use_read_only_endpoints():
    for mode, value, kind, body, parameter in (
        ("dns_resolve", "example.org", "domain", {"example.org": "192.0.2.1"}, "hostnames"),
        ("dns_reverse", "192.0.2.1", "ip-dst", {"192.0.2.1": ["example.org"]}, "ips"),
    ):
        response = Mock(status_code=200)
        response.json.return_value = body
        with patch.object(shodan.requests, "get", return_value=response) as get:
            result = shodan.handler(query(value, kind, mode=mode))
        get.assert_called_once_with(
            f"https://api.shodan.io/dns/{mode.removeprefix('dns_')}",
            params={"key": "sample-key", parameter: value},
            timeout=(5, 15),
            allow_redirects=False,
        )
        (obj,) = result["results"]["Object"]
        assert obj["name"] == "domain-ip" and "first_seen" not in obj and "last_seen" not in obj


def test_invalid_mode_and_network_errors_are_safe():
    assert "error" in shodan.handler(query(mode="host_history"))
    with patch.object(shodan.requests, "get", side_effect=requests.Timeout("sample-key")):
        result = shodan.handler(query(mode="dns_resolve"))
    assert "sample-key" not in result["error"]
