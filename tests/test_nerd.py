import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.expansion import nerd

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(ip="192.0.2.1", **config):
    return json.dumps(
        {"attribute": {"type": "ip-src", "value": ip, "uuid": UUID}, "config": {"apikey": "test-key", **config}}
    )


def test_full_mode_retains_activity_and_leaves_dns_undated():
    body = {
        "ip": "192.0.2.1",
        "rep": 0.9,
        "first_seen": "2026-03-01T04:00:00Z",
        "last_activity": "2026-03-02T03:02:01",
        "ts_last_update": "2026-03-10T00:00:00",
        "hostname": "example.org",
        "asn": [64496],
        "bl": [{"name": "fixture"}],
    }
    with patch.object(nerd.requests, "get", return_value=Mock(status_code=200, json=Mock(return_value=body))) as get:
        domain, report = nerd.handler(query(mode="full"))["results"]["Object"]
    get.assert_called_once_with(
        f"{nerd.DEFAULT_URL}/api/v1/ip/192.0.2.1/full",
        headers={"Authorization": "test-key", "Accept": "application/json"},
        timeout=(5, 15),
        allow_redirects=False,
    )
    assert domain["name"] == "domain-ip" and "last_seen" not in domain
    assert report["first_seen"] == "2026-03-01T04:00:00+00:00"
    assert report["last_seen"] == "2026-03-02T03:02:01+00:00"


def test_reputation_no_match_and_mismatch():
    with patch.object(nerd.requests, "get") as get:
        get.return_value = Mock(status_code=404, json=Mock(return_value={"error": "IP address not found"}))
        report = nerd.handler(query())["results"]["Object"][0]
        assert report["name"] == "annotation" and "last_seen" not in report
        get.return_value = Mock(status_code=200, json=Mock(return_value={"ip": "192.0.2.2"}))
        assert "did not identify" in nerd.handler(query())["error"]


def test_invalid_and_failed_lookups_do_not_leak_tokens():
    with patch.object(nerd.requests, "get") as get:
        assert "IPv4" in nerd.handler(query("2001:db8::1"))["error"]
        assert "valid NERD API key" in nerd.handler(query(apikey="invalid key"))["error"]
        get.assert_not_called()
        get.side_effect = requests.Timeout("test-key")
        assert "test-key" not in nerd.handler(query())["error"]
