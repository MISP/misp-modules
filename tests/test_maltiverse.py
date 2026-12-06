import hashlib
import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import maltiverse

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(kind, value, **config):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": UUID, "to_ids": True}, "config": config})


def run(kind, value, data, status=200, **config):
    response = Mock(status_code=status)
    response.json.return_value = data
    with patch.object(maltiverse.requests, "get", return_value=response) as get:
        result = maltiverse.handler(query(kind, value, **config))
    return result, get


def test_dates_describe_dns_and_listing_evidence_separately():
    record = {
        "hostname": "example.org",
        "classification": "whitelist",
        "creation_time": "2024-01-01",
        "resolved_ip": [
            {"ip_addr": "192.0.2.1", "timestamp": "2025-01-27T00:00:00Z"},
            {"ip_addr": "192.0.2.1", "timestamp": "2025-01-22T00:00:00Z"},
        ],
        "blacklist": [{"source": "Example list", "first_seen": "2024-08-08", "last_seen": "2025-02-02"}],
    }
    result, get = run("domain", "Example.org.", record)
    get.assert_called_once_with(
        "https://api.maltiverse.com/hostname/example.org",
        headers={"Accept": "application/json"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    listing, dns, catalog = result["results"]["Object"]
    assert listing["first_seen"] == "2024-08-08T00:00:00+00:00"
    assert listing["last_seen"] == "2025-02-02T00:00:00+00:00"
    assert dns["name"] == "domain-ip" and dns["first_seen"] == "2025-01-22T00:00:00+00:00"
    assert dns["last_seen"] == "2025-01-27T00:00:00+00:00"
    assert "first_seen" not in catalog and "last_seen" not in catalog
    assert all(o["ObjectReference"][0]["referenced_uuid"] == UUID for o in (listing, dns, catalog))


@pytest.mark.parametrize(
    "kind,value,endpoint",
    [
        ("md5", "a" * 32, "sample/md5/" + "a" * 32),
        ("sha256", "b" * 64, "sample/" + "b" * 64),
        ("ip-dst", "2001:0db8::1", "ip/2001%3Adb8%3A%3A1"),
    ],
)
def test_routing_and_missing_record(kind, value, endpoint):
    result, get = run(kind, value, None, status=404)
    assert result["results"]["Object"] == []
    assert get.call_args.args[0] == f"{maltiverse.API_URL}/{endpoint}"


def test_urls_are_looked_up_by_checksum_and_token_is_passed_as_bearer():
    value = "https://example.org/a?b=c"
    checksum = hashlib.sha256(value.encode()).hexdigest()
    result, get = run("url", value, {"urlchecksum": checksum, "classification": "example"}, apikey="sample-key")
    assert get.call_args.args[0] == f"{maltiverse.API_URL}/url/{checksum}"
    assert get.call_args.kwargs["headers"]["Authorization"] == "Bearer sample-key"
    assert result["results"]["Object"][0]["name"] == "annotation"


def test_hash_record_returns_file_and_mismatch_is_rejected():
    value = "a" * 40
    result, _ = run("sha1", value, {"sha1": value.upper(), "sha256": "a" * 64})
    assert result["results"]["Object"][0]["name"] == "file"
    result, _ = run("sha1", value, {"sha1": "b" * 40})
    assert "different observable" in result["error"]


def test_http_and_network_failures_hide_response_bodies_and_credentials():
    assert run("domain", "example.org", {"error": "token"}, status=401)[0]["error"] == "Maltiverse returned HTTP 401."
    with patch.object(maltiverse.requests, "get", side_effect=requests.Timeout("token")):
        assert "token" not in maltiverse.handler(query("domain", "example.org"))["error"]
