import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import netlas

SOURCE_UUID = "4f1d2b6e-2a51-4c3d-9a2f-6a7d3c9e1b20"
TEMPLATES = {
    "annotation": "5d8dc046-15a1-4ca3-a09f-ed4ede7c4487",
    "dns-record": "f023c8f0-81ab-41f3-9f5d-fa597a34a9b9",
    "ip-port": "9f8cea74-16fe-4968-a2b4-026676949ac6",
    "x509": "d1ab756a-26b5-4349-9f43-765630f0911c",
}
SHA256 = "ab" * 32
IP = "198.51.100.24"
CERTIFICATE = {
    "fingerprint_sha256": SHA256,
    "fingerprint_sha1": "cd" * 20,
    "fingerprint_md5": "ef" * 16,
    "issuer_dn": "CN=Example CA",
    "subject_dn": "CN=portal.example",
    "serial_number": "123",
    "signature_algorithm": {"name": "ECDSA-SHA256"},
    "validity": {"start": "2026-03-01T00:00:00Z", "end": "2027-03-01T00:00:00Z"},
    "names": ["portal.example", "*.example.com"],
}
SERVICE = {
    "host": "portal.example",
    "ip": IP,
    "port": 443,
    "protocol": "https",
    "prot4": "tcp",
    "scan_date": "2026-03-24",
    "@timestamp": "2026-03-24T12:00:00Z",
    "certificate": CERTIFICATE,
}


def _query(attribute_type, value, **config):
    return json.dumps(
        {
            "attribute": {"type": attribute_type, "value": value, "uuid": SOURCE_UUID, "to_ids": True},
            "config": {"api_key": " fixture-key ", **config},
        }
    )


def _response(*rows, status=200):
    return Mock(status_code=status, **{"json.return_value": {"items": [{"data": row} for row in rows]}})


def _objects(result):
    (source,) = result["results"]["Attribute"]
    assert source["uuid"] == SOURCE_UUID
    assert source["to_ids"] is True
    objects = result["results"]["Object"]
    for obj in objects:
        assert obj["template_uuid"] == TEMPLATES[obj["name"]]
        assert int(obj["template_version"]) > 0
        references = {(ref["referenced_uuid"], ref["relationship_type"]) for ref in obj["ObjectReference"]}
        assert (SOURCE_UUID, "describes") in references
        assert all(field["to_ids"] is False for field in obj["Attribute"])
    return objects


def _one(objects, name):
    (obj,) = (obj for obj in objects if obj["name"] == name)
    return obj, {field["object_relation"]: field["value"] for field in obj["Attribute"]}


def _coverage(objects):
    _, fields = _one(objects, "annotation")
    assert fields["ref"] == "https://docs.netlas.io/api-reference/"
    return json.loads(fields["text"])


def test_hostname_uses_native_service_dns_and_certificate_templates():
    dns = {
        "domain": "portal.example",
        "a": [IP, IP],
        "aaaa": ["2001:0db8::1"],
        "ns": ["NS.Example."],
        "mx": "10 Mail.Example.",
        "txt": ["ignored"],
        "@timestamp": "2026-03-24T12:00:00Z",
    }
    other_host = dict(SERVICE, host="other.example")
    with patch.object(netlas.requests, "get", side_effect=[_response(SERVICE, other_host), _response(dns)]) as get:
        result = netlas.handler(_query("hostname", "Portal.Example."))

    assert [call.args[0] for call in get.call_args_list] == [
        "https://app.netlas.io/api/responses/",
        "https://app.netlas.io/api/domains/",
    ]
    assert [call.kwargs["params"]["q"] for call in get.call_args_list] == [
        'host:"portal.example"',
        'domain:"portal.example"',
    ]
    for call in get.call_args_list:
        assert call.kwargs["headers"] == {"Authorization": "Bearer fixture-key"}
        assert call.kwargs["allow_redirects"] is False
        assert call.kwargs["timeout"] == (4, 10)
        assert "indices" not in call.kwargs["params"]
    assert "certificate.fingerprint_sha256" in get.call_args_list[0].kwargs["params"]["fields"]
    assert "certificate.chain" not in get.call_args_list[0].kwargs["params"]["fields"]
    objects = _objects(result)
    service, fields = _one(objects, "ip-port")
    assert fields["ip"] == IP
    assert int(fields["dst-port"]) == 443
    assert fields["protocol"] == "tcp"
    assert "Application protocol https" in fields["text"]
    assert "Netlas scan date 2026-03-24" in fields["text"]
    assert service["last_seen"] == "2026-03-24T00:00:00+00:00"
    assert "first_seen" not in service
    assert "Netlas indexed 2026-03-24T12:00:00+00:00" in fields["text"]
    cert, fields = _one(objects, "x509")
    assert fields["x509-fingerprint-sha256"] == SHA256
    assert fields["issuer"] == "CN=Example CA"
    assert fields["validity-not-before"] == "2026-03-01T00:00:00+00:00"
    assert {field["value"] for field in cert["Attribute"] if field["object_relation"] == "dns_names"} == {
        "portal.example",
        "*.example.com",
    }
    assert any(
        ref["relationship_type"] == "uses" and ref["referenced_uuid"] == cert["uuid"]
        for ref in service["ObjectReference"]
    )
    _, fields = _one(objects, "dns-record")
    assert fields == {
        "queried-domain": "portal.example",
        "a-record": IP,
        "aaaa-record": "2001:db8::1",
        "ns-record": "ns.example",
        "mx-record": "mail.example",
        "text": "Netlas indexed 2026-03-24T12:00:00+00:00",
    }
    assert _coverage(objects)["collections"]["responses"]["matched_rows_used"] == 1


def test_ipv6_dns_lookup_keeps_only_the_matching_address():
    dns = {"domain": "example.com", "aaaa": ["2001:db8::1", "2001:db8::2"], "a": [IP]}
    with patch.object(netlas.requests, "get", return_value=_response(dns)) as get:
        result = netlas.handler(_query("ip-dst", "2001:0DB8::0001"))
    assert get.call_count == 1
    assert get.call_args.args[0] == "https://app.netlas.io/api/domains/"
    assert get.call_args.kwargs["params"]["q"] == 'aaaa:"2001:db8::1"'
    _, fields = _one(_objects(result), "dns-record")
    assert fields == {"queried-domain": "example.com", "aaaa-record": "2001:db8::1"}


@pytest.mark.parametrize("algorithm", ["sha256", "sha1", "md5"])
def test_certificate_lookup_uses_exact_fingerprint_and_deduplicates(algorithm):
    fingerprint = CERTIFICATE[f"fingerprint_{algorithm}"]
    colon_separated = ":".join(fingerprint[index : index + 2].upper() for index in range(0, len(fingerprint), 2))
    with patch.object(netlas.requests, "get", side_effect=[_response(SERVICE), _response(CERTIFICATE)]) as get:
        result = netlas.handler(_query(f"x509-fingerprint-{algorithm}", colon_separated))
    assert [call.args[0] for call in get.call_args_list] == [
        "https://app.netlas.io/api/responses/",
        "https://app.netlas.io/api/certs/",
    ]
    assert all(
        call.kwargs["params"]["q"] == f'certificate.fingerprint_{algorithm}:"{fingerprint}"'
        for call in get.call_args_list
    )
    _, cert_fields = _one(_objects(result), "x509")
    assert cert_fields[f"x509-fingerprint-{algorithm}"] == fingerprint


def test_first_page_limits_services_dns_answers_and_certificate_names():
    dns = {"domain": "portal.example", "a": [IP, "198.51.100.25"]}
    second_service = dict(SERVICE, port=444)
    with patch.object(netlas.requests, "get", side_effect=[_response(SERVICE, second_service), _response(dns)]) as get:
        result = netlas.handler(_query("domain", "portal.example", max_results="1"))
    assert get.call_count == 2
    objects = _objects(result)
    service, _ = _one(objects, "ip-port")
    cert, _ = _one(objects, "x509")
    dns_obj, _ = _one(objects, "dns-record")
    assert len([field for field in cert["Attribute"] if field["object_relation"] == "dns_names"]) == 1
    assert len([field for field in dns_obj["Attribute"] if field["object_relation"] == "a-record"]) == 1
    assert service["name"] == "ip-port"
    coverage = _coverage(objects)["collections"]
    assert coverage["responses"]["limit_reached"] is True
    assert coverage["domains"]["record_limit_reached"] is True


def test_partial_results_report_unavailable_collection():
    with patch.object(netlas.requests, "get", side_effect=[_response(SERVICE), _response(status=429)]):
        result = netlas.handler(_query("ip-src", IP))
    assert (
        _coverage(_objects(result))["collections"]["domains"]["error"]
        == "HTTP 429. The API rate limit or quota was reached."
    )


def test_no_matches_returns_coverage_object():
    with patch.object(netlas.requests, "get", return_value=_response()):
        result = netlas.handler(_query("domain", "example.com"))
    assert _coverage(_objects(result))["observation_objects"] == 0


@pytest.mark.parametrize(
    "query",
    [
        _query("domain", '*" OR *:*'),
        _query("ip-src", "198.51.100.0/24"),
        _query("x509-fingerprint-sha256", "bad"),
        _query("domain", "example.com", max_results=True),
        _query("domain", "example.com", max_results=21),
        _query("domain", "example.com", api_key=""),
    ],
)
def test_invalid_input_never_calls_netlas(query):
    with patch.object(netlas.requests, "get") as get:
        assert "error" in netlas.handler(query)
    get.assert_not_called()


def test_failed_collections_do_not_leak_request_details():
    timeout = requests.Timeout("fixture-key")
    with patch.object(netlas.requests, "get", side_effect=[timeout, _response({"detail": "fixture-key"}, status=403)]):
        result = netlas.handler(_query("domain", "example.com"))
    assert "timed out" in result["error"]
    assert "HTTP 403" in result["error"]
    assert "fixture-key" not in result["error"]
