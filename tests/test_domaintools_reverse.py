import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.expansion import domaintools_reverse as dt

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(kind="domain", value="Example.Org.", **config):
    return json.dumps(
        {"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": {"api_key": "test-key", **config}}
    )


def reply(data):
    return Mock(status_code=200, json=Mock(return_value={"response": data}))


def test_reverse_ip_and_host_domains_are_linked_and_globally_bounded():
    row = {"ip_address": "192.0.2.1", "domain_names": ["a.example", "b.example"]}
    with patch.object(dt.requests, "get") as get:
        get.return_value = reply({"ip_addresses": [row, {"ip_address": "192.0.2.2", "domain_names": ["a.example"]}]})
        result = dt.handler(query(max_results=2))["results"]
        assert get.call_args.args[0] == f"{dt.API_ORIGIN}/v1/example.org/reverse-ip/"
        assert len(result["Object"]) == 2
        get.return_value = reply({"ip_addresses": row})
        obj = dt.handler(query("ip-dst", "192.0.2.1"))["results"]["Object"][0]
        assert get.call_args.args[0] == f"{dt.API_ORIGIN}/v1/192.0.2.1/host-domains/"
    assert obj["name"] == "domain-ip" and obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert "first_seen" not in obj and "last_seen" not in obj


def test_reverse_nameserver_uses_inventory_associations():
    report = {
        "name_server": {"hostname": "example.org"},
        "primary_domains": ["a.example"],
        "secondary_domains": ["b.example"],
    }
    with patch.object(dt.requests, "get", return_value=reply(report)) as get:
        objects = dt.handler(query(mode="reverse_nameserver"))["results"]["Object"]
    assert get.call_args.args[0] == f"{dt.API_ORIGIN}/v1/example.org/name-server-domains/"
    assert all(o["name"] == "domain-ip" for o in objects)
    assert any(a["value"] == "Primary nameserver match for example.org" for a in objects[0]["Attribute"])


def test_ip_whois_preserves_archive_time_and_checks_range():
    report = {
        "range": "192.0.2.0/24",
        "organization": "Example",
        "record_date": "2026-03-01",
        "whois_record": "Sample record",
    }
    with patch.object(dt.requests, "get", return_value=reply(report)) as get:
        (obj,) = dt.handler(query("ip-src", "192.0.2.1", mode="reverse_ip_whois"))["results"]["Object"]
        assert "does not contain" in dt.handler(query("ip-src", "192.0.3.1", mode="reverse_ip_whois"))["error"]
    assert get.call_args.kwargs["params"]["ip"] == "192.0.3.1"
    assert obj["name"] == "whois" and obj["first_seen"] == obj["last_seen"] == "2026-03-01T00:00:00+00:00"


def test_reverse_whois_requests_a_quote_with_signed_credentials():
    report = {"domain_count": {"current": 3, "historic": 4}, "report_price": {"historic": 99}}
    with patch.object(dt.requests, "get", return_value=reply(report)) as get:
        (obj,) = dt.handler(query("whois-registrant-email", "admin@example.org", scope="historic", username="legacy"))[
            "results"
        ]["Object"]
    params = get.call_args.kwargs["params"]
    assert params["mode"] == "quote" and params["scope"] == "historic"
    assert params["terms"] == "admin@example.org" and len(params["signature"]) == 64
    assert "test-key" not in str(get.call_args)
    assert obj["name"] == "annotation"


def test_invalid_mode_and_request_failures():
    with patch.object(dt.requests, "get") as get:
        assert "does not support" in dt.handler(query(mode="reverse_ip_whois"))["error"]
        get.assert_not_called()
        get.side_effect = requests.Timeout("test-key")
        assert "test-key" not in dt.handler(query())["error"]
