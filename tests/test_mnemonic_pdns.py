import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import mnemonic_pdns

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
ROW = {
    "query": "example.org",
    "rrtype": "a",
    "answer": "192.0.2.10",
    "times": 4,
    "tlp": "amber",
    "firstSeenTimestamp": 1710000000123,
    "lastSeenTimestamp": 1710003600456,
    "minTtl": 180,
    "maxTtl": 360,
}


def request(value="example.org", kind="domain", config=None):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": UUID, "to_ids": True}, "config": config})


def run(row=ROW, status=200, **kwargs):
    response = Mock(status_code=status)
    response.json.return_value = {"responseCode": 200, "data": [] if row is None else [row]}
    with patch.object(mnemonic_pdns.requests, "get", return_value=response) as get:
        result = mnemonic_pdns.handler(request(**kwargs))
    return result, get


def test_passive_dns_observations_and_provider_markings():
    result, get = run(value="Example.org.")
    get.assert_called_once_with(
        f"{mnemonic_pdns.BASE_URL}/example.org",
        headers={"Accept": "application/json"},
        params={"aggregate": "true", "includeAnonymous": "true", "limit": 25},
        timeout=(5, 25),
        allow_redirects=False,
    )
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "passive-dns"
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert obj["first_seen"] == "2024-03-09T16:00:00.123000+00:00"
    assert obj["last_seen"] == "2024-03-09T17:00:00.456000+00:00"
    values = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert values["rrname"] == "example.org" and values["rdata"] == "192.0.2.10"
    assert json.loads(values["text"])["maxTtl"] == 360
    assert all(not a["to_ids"] and a["Tag"][0]["name"] == "tlp:amber" for a in obj["Attribute"])
    assert result["results"]["Attribute"][0]["to_ids"] is True


def test_private_reverse_lookup_uses_argus_key_and_configured_limit():
    _, get = run(kind="ip-dst", value="2001:db8::1", config={"apikey": "sample-key", "max_results": "2"})
    assert get.call_args.args[0].endswith("/2001%3Adb8%3A%3A1")
    assert get.call_args.kwargs["headers"]["Argus-API-Key"] == "sample-key"
    assert get.call_args.kwargs["params"] == {"aggregate": "true", "includeAnonymous": "false", "limit": 2}


def test_redacted_observation_dates_are_not_replaced_by_record_metadata():
    result, _ = run(row=dict(ROW, firstSeenTimestamp=0, lastSeenTimestamp=0, createdTimestamp=1710000000000))
    (obj,) = result["results"]["Object"]
    assert "first_seen" not in obj and "last_seen" not in obj


def test_empty_results_keep_the_original_attribute():
    result, _ = run(row=None)
    assert result["results"]["Object"] == []
    assert result["results"]["Attribute"][0]["uuid"] == UUID


@pytest.mark.parametrize("options", [{"value": "example.org/path"}, {"config": {"max_results": True}}, {"kind": "url"}])
def test_invalid_requests_do_not_contact_provider(options):
    result, get = run(**options)
    assert "error" in result
    get.assert_not_called()


def test_errors_are_sanitized():
    assert run(status=429)[0] == {"error": "mnemonic PassiveDNS returned HTTP 429."}
    with patch.object(mnemonic_pdns.requests, "get", side_effect=requests.Timeout("private details")):
        assert mnemonic_pdns.handler(request()) == {"error": "mnemonic PassiveDNS request failed."}
