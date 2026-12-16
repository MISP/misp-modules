import pytest

from misp_modules.modules.expansion import microsoft_graph_certificate as module
from tests.graph_helpers import END, SOURCE, TIME, UTC, api, check_window, fields, query

KIND = "x509-fingerprint-sha1"
SHA1 = "fb96551505f1edb24dd3b36fcffdb765833b8118"


def test_certificate_lookup():
    row = {
        "id": "graph-id",
        "firstSeenDateTime": TIME,
        "lastSeenDateTime": END,
        "sha1": SHA1,
        "serialNumber": "123",
        "sslVersion": "3",
        "issueDateTime": "2023-01-01T00:00:00Z",
        "expirationDateTime": "2025-01-01T00:00:00Z",
        "subject": {
            "commonName": "example.org",
            "alternateName": ["www.example.org", "*.example.org", "192.0.2.1", "bad/name"],
        },
        "issuer": {"organizationName": "CA", "address": {"countryOrRegion": "US"}},
    }
    with api({"value": [row]}) as send:
        (obj,) = module.handler(query(SHA1.upper(), KIND))["results"]["Object"]
    assert send.call_args.args[1].endswith("/threatIntelligence/sslCertificates")
    assert send.call_args.kwargs["params"] == {"$search": f'"sha1:{SHA1}"', "$top": 1}
    assert obj["name"] == "x509" and obj["ObjectReference"][0]["referenced_uuid"] == SOURCE
    attrs = fields(obj)
    assert attrs["x509-fingerprint-sha1"] == SHA1 and attrs["serial-number"] == "123"
    assert attrs["issuer-country"] == "US" and attrs["issuer-organization"] == "CA"
    assert attrs["subject-common-name"] == "example.org" and attrs["ip"] == "192.0.2.1"
    assert attrs["validity-not-before"].startswith("2023") and attrs["validity-not-after"].startswith("2025")
    assert [a["value"] for a in obj["Attribute"] if a["object_relation"] == "dns_names"] == [
        "www.example.org",
        "*.example.org",
    ]
    check_window(obj, UTC, END)


def test_validity_dates_are_independent():
    with api({"value": [{"sha1": SHA1, "issueDateTime": TIME, "expirationDateTime": END}]}):
        (obj,) = module.handler(query(":".join(SHA1[i : i + 2] for i in range(0, 40, 2)), KIND))["results"]["Object"]
    check_window(obj)


@pytest.mark.parametrize("value", ["not-a-sha1", "a" * 39, 'a" or *'])
def test_bad_fingerprint(value):
    with api() as send:
        assert "error" in module.handler(query(value, KIND))
    send.assert_not_called()


def test_mismatched_response():
    with api({"value": [{"sha1": "a" * 40}]}):
        assert "error" in module.handler(query(SHA1, KIND))
