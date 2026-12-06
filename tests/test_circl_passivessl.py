import json
from unittest.mock import patch

import pytest

from misp_modules.modules.expansion import circl_passivessl

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
FINGERPRINT = "1234567890ab" * 3 + "cdef"
CERTIFICATE = {
    "info": {"subject": "CN=example.org", "not_before": "2014-10-01T04:30:00Z"},
    "raw": "-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----",
    "icsi": {"first_seen": "16469", "last_seen": "16596"},
}


def run(kind, value, *, hits=None, details=CERTIFICATE):
    attribute = {"type": kind, "value": value, "uuid": UUID}
    request = json.dumps({"attribute": attribute, "config": {"username": "test", "password": "sample"}})
    with patch.object(circl_passivessl.pypssl, "PyPSSL") as factory:
        client = factory.return_value
        client.query_cert.return_value = hits
        client.query.return_value = hits
        if isinstance(details, Exception):
            client.fetch_cert.side_effect = details
        else:
            client.fetch_cert.return_value = details
        result = circl_passivessl.handler(request)
    return result, client


def test_fingerprint_lookup_links_certificate_and_observed_ips():
    hits = {"certificate": FINGERPRINT, "hits": 4, "seen": ["192.0.2.1", "192.0.2.1", "2001:db8::1", "bad"]}
    result, client = run("x509-fingerprint-sha1", FINGERPRINT.upper(), hits=hits)
    client.query_cert.assert_called_once_with(FINGERPRINT, timeout=20)
    client.fetch_cert.assert_called_once_with(FINGERPRINT, make_datetime=False, timeout=20)
    assert not client.query.called
    source, *addresses = result["results"]["Attribute"]
    assert source["uuid"] == UUID
    assert [a["value"] for a in addresses] == ["192.0.2.1", "2001:db8::1"]
    assert all("first_seen" not in a and "last_seen" not in a and not a["to_ids"] for a in addresses)
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "x509"
    assert obj["first_seen"] == "2015-02-03T00:00:00+00:00"
    assert obj["last_seen"] == "2015-06-10T00:00:00+00:00"
    references = {(ref["referenced_uuid"], ref["relationship_type"]) for ref in obj["ObjectReference"]}
    assert references == {(UUID, "related-to"), *((a["uuid"], "seen-by") for a in addresses)}
    assert any(a["value"] == CERTIFICATE["raw"] for a in obj["Attribute"])


def test_ip_port_preserves_source_and_falls_back_when_certificate_details_fail():
    result, client = run(
        "ip-src|port",
        "192.0.2.2|443",
        hits={"192.0.2.2": {"certificates": [FINGERPRINT]}},
        details=ValueError("sensitive response"),
    )
    client.query.assert_called_once_with("192.0.2.2", timeout=20)
    (source,) = result["results"]["Attribute"]
    assert source["uuid"] == UUID and source["value"] == "192.0.2.2|443"
    (obj,) = result["results"]["Object"]
    assert "first_seen" not in obj and "last_seen" not in obj
    assert [a["value"] for a in obj["Attribute"]] == [FINGERPRINT]
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID


@pytest.mark.parametrize("hits", [{"seen": [], "certificate": "0" * 40}, {"seen": "192.0.2.1"}])
def test_invalid_reverse_result_does_not_fetch_certificate(hits):
    result, client = run("sha1", FINGERPRINT, hits=hits)
    assert "error" in result
    client.fetch_cert.assert_not_called()


def test_bad_fingerprint_is_rejected_before_provider_request():
    result, client = run("sha1", "invalid")
    assert "fingerprint" in result["error"]
    client.query_cert.assert_not_called()


def test_reverse_lookup_miss_keeps_source_attribute():
    result, client = run("sha1", FINGERPRINT, hits={})
    assert result["results"]["Attribute"][0]["uuid"] == UUID
    assert result["results"]["Object"] == []
    client.fetch_cert.assert_not_called()


def test_empty_config_keeps_the_existing_missing_authentication_message():
    request = json.dumps({"attribute": {"type": "ip-src", "value": "192.0.2.1", "uuid": UUID}, "config": {}})
    assert circl_passivessl.handler(request) == {"error": "CIRCL Passive SSL authentication is missing."}
