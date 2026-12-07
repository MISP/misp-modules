import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import microsoft_threat_intelligence as graph

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(kind="domain", value="Example.Org", **config):
    return json.dumps(
        {"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": {"token": "test-key", **config}}
    )


def response(data, status=200):
    return Mock(status_code=status, json=Mock(return_value=data))


@pytest.mark.parametrize(
    ("kind", "config", "record_type", "answer"),
    [
        ("domain", {}, "A", "192.0.2.1"),
        ("hostname", {"record_type": "cname"}, "CNAME", "target.example.org"),
    ],
)
def test_passive_dns_filters_record_type_and_preserves_observations(kind, config, record_type, answer):
    row = {
        "parentHost": {"id": "example.org"},
        "artifact": {"id": answer},
        "recordType": record_type,
        "firstSeenDateTime": "2023-08-01T04:05:06Z",
        "lastSeenDateTime": "2023-08-03T07:08:09Z",
        "collectedDateTime": "2023-08-04T00:00:00Z",
    }
    with patch.object(graph.requests, "request", return_value=response({"value": [row, row]})) as req:
        (obj,) = graph.handler(query(kind, max_results=1, **config))["results"]["Object"]
    assert obj["name"] == "passive-dns" and obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert obj["first_seen"] == "2023-08-01T04:05:06+00:00"
    assert obj["last_seen"] == "2023-08-03T07:08:09+00:00"
    req.assert_called_once_with(
        "GET",
        f"{graph.API_URL}/example.org/passiveDns",
        headers={"Authorization": "Bearer test-key", "Accept": "application/json"},
        params={"$top": 1, "$filter": f"recordType eq '{record_type}'"},
        timeout=(5, 20),
        allow_redirects=False,
    )


@pytest.mark.parametrize("record_type", ["A,AAAA", 28])
def test_passive_dns_rejects_invalid_record_type_before_request(record_type):
    with patch.object(graph.requests, "request") as req:
        assert "record_type" in graph.handler(query(record_type=record_type))["error"]
    req.assert_not_called()


def test_reverse_dns_normalizes_ipv6_and_makes_no_extra_queries():
    with patch.object(
        graph.requests, "request", return_value=response({"value": [], "@odata.nextLink": "https://example.net"})
    ) as req:
        assert graph.handler(query("ip-src", "2001:0db8::1", record_type="A"))["results"]["Object"] == []
    assert req.call_args.args[1] == f"{graph.API_URL}/2001%3Adb8%3A%3A1/passiveDnsReverse"
    assert req.call_args.kwargs["params"] == {"$top": 25}
    assert req.call_count == 1


def test_client_credentials_and_whois_register_date_does_not_set_observation():
    whois = {
        "registrar": {"organization": "Example"},
        "registrationDateTime": "2020-06-07T04:00:00Z",
        "nameservers": [{"host": {"id": "ns.example.org"}}],
    }
    with patch.object(
        graph.requests, "request", side_effect=[response({"access_token": "response-token"}), response(whois)]
    ) as req:
        objects = graph.handler(
            query(mode="whois", token=None, tenant_id=UUID, client_id=UUID, client_secret="fixture")
        )["results"]["Object"]
    assert objects[0]["name"] == "whois" and "first_seen" not in objects[0]
    assert any(a["value"] == "ns.example.org" for a in objects[0]["Attribute"])
    assert req.call_args_list[0].args[1].startswith("https://login.microsoftonline.com/")
    assert req.call_args_list[1].kwargs["headers"]["Authorization"] == "Bearer response-token"


def test_invalid_mode_and_errors_do_not_surface_secrets():
    with patch.object(graph.requests, "request") as req:
        assert "Unknown" in graph.handler(query(mode="../devices"))["error"]
        req.assert_not_called()
        req.side_effect = requests.Timeout("test-key")
        assert "test-key" not in graph.handler(query())["error"]


def test_tls_certificate_observations_use_x509_object():
    item = {
        "firstSeenDateTime": "2023-09-10T00:00:00Z",
        "sslCertificate": {"sha1": "a" * 40, "issueDateTime": "2022-10-10T00:00:00Z"},
    }
    with patch.object(graph.requests, "request", return_value=response({"value": [item]})):
        (obj,) = graph.handler(query(mode="sslCertificates"))["results"]["Object"]
    assert obj["name"] == "x509" and obj["first_seen"] == "2023-09-10T00:00:00+00:00"
    assert any(a["value"] == "a" * 40 for a in obj["Attribute"])
