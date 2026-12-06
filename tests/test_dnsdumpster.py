import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.expansion import dnsdumpster

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
RECORDS = {
    "a": [{"host": "example.org", "ips": [{"ip": "192.0.2.1", "country_code": "LU", "asn": "64500"}]}],
    "mx": [{"host": "mail.example.org", "ips": [{"ip": "2001:db8::1", "ptr": "mail.example.org."}]}],
    "ns": [{"host": "ns.example.org", "ips": []}],
    "txt": ["v=spf1 -all"],
}


def query(value="example.org", **config):
    return json.dumps(
        {"attribute": {"type": "domain", "value": value, "uuid": UUID}, "config": {"apikey": "sample-key", **config}}
    )


def run(data=RECORDS, status=200, **kwargs):
    reply = Mock(status_code=status)
    reply.json.return_value = data
    with patch.object(dnsdumpster.requests, "get", return_value=reply) as get:
        result = dnsdumpster.handler(query(**kwargs))
    return result, get


def test_lookup_uses_the_provider_api_and_returns_linked_dns_objects():
    result, get = run(value="Example.org.", page="2")
    get.assert_called_once_with(
        "https://api.dnsdumpster.com/domain/example.org",
        params={"page": 2},
        headers={"Accept": "application/json", "X-API-Key": "sample-key"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    host, mail, nameserver, text = result["results"]["Object"]
    assert [obj["name"] for obj in (host, mail, nameserver, text)] == [
        "domain-ip",
        "domain-ip",
        "annotation",
        "dns-record",
    ]
    values = {a["object_relation"]: a["value"] for a in host["Attribute"]}
    assert values["domain"] == "example.org" and values["ip"] == "192.0.2.1"
    assert json.loads(values["text"]) == {"asn": "64500", "country_code": "LU"}
    assert any(a["value"] == "v=spf1 -all" for a in text["Attribute"])
    for obj in (host, mail, nameserver, text):
        assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
        assert "first_seen" not in obj and "last_seen" not in obj


def test_limit_returns_truncation_annotation_and_preserves_input():
    result, _ = run(max_results="1")
    host, context = result["results"]["Object"]
    assert host["name"] == "domain-ip" and context["name"] == "annotation"
    assert "limit" in context["Attribute"][0]["value"]
    assert result["results"]["Attribute"][0]["uuid"] == UUID


def test_empty_provider_result_has_no_enrichment():
    result, _ = run(data={"a": []})
    assert result["results"]["Object"] == []


def test_configuration_errors_fail_before_network_call():
    for options in ({"value": "domain.test/api"}, {"page": 0}, {"apikey": ""}):
        result, get = run(**options)
        assert "error" in result
        get.assert_not_called()


def test_failure_never_includes_provider_body_or_credentials():
    assert run(status=429)[0] == {"error": "DNSDumpster returned HTTP 429."}
    with patch.object(dnsdumpster.requests, "get", side_effect=requests.Timeout("sample-key")):
        assert dnsdumpster.handler(query()) == {"error": "DNSDumpster request failed or returned invalid JSON."}
