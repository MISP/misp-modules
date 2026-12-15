import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import whoisxmlapi as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="Example.org.", kind="domain", config=None):
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": UUID},
            "config": {"apikey": "test-secret"} if config is None else config,
        }
    )


@pytest.fixture
def call():
    with patch.object(module.requests, "post") as call:
        call.return_value.status_code = 200
        yield call


@pytest.mark.parametrize("dated", [False, True])
def test_expansion(call, dated):
    call.return_value.json.return_value = {
        "WhoisRecord": {
            "domainName": "example.org",
            "registrarName": "Example Registrar",
            "createdDate": "2020-04-04T00:00:00Z",
            "registryData": {"expiresDate": "2028-04-04T00:00:00Z"},
            "rawText": "private",
        }
    }
    request = json.loads(query())
    if dated:
        request["attribute"].update(first_seen="2023-01-01T04:00:00+02:00", last_seen="2023-01-05T05:30:00+01:00")
    results = module.handler(json.dumps(request))["results"]
    call.assert_called_once()
    params = call.call_args.kwargs
    assert params["timeout"] and params["allow_redirects"] is False
    assert results["Attribute"][0]["uuid"] == UUID
    (obj,) = results["Object"]
    if dated:
        assert obj["first_seen"] == "2023-01-01T02:00:00+00:00"
        assert obj["last_seen"] == "2023-01-05T04:30:00+00:00"
    else:
        assert "first_seen" not in obj and "last_seen" not in obj
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert all(a["to_ids"] is False for a in obj["Attribute"])
    fields = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert params["json"] == {"domainName": "example.org", "apiKey": "test-secret", "outputFormat": "JSON"}
    assert obj["name"] == "whois" and fields["registrar"] == "Example Registrar"
    assert fields["creation-date"].startswith("2020-04-04") and fields["expiration-date"].startswith("2028-04-04")
    assert "private" not in json.dumps(results)


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="bad/name.example"))
    call.assert_not_called()


def test_credentials_required_before_lookup(call):
    assert "error" in module.handler(query(config={}))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {"WhoisRecord": {"domainName": "other.org"}}
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_no_match_preserves_source(call):
    call.return_value.json.return_value = {
        "WhoisRecord": {"domainName": "example.org", "dataError": "MISSING_WHOIS_DATA"}
    }
    result = module.handler(query())["results"]
    (obj,) = result["Object"]
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == result["Attribute"][0]["uuid"] == UUID
    assert obj["Attribute"][0]["value"] == "WhoisXML API returned no usable registration details."
    assert obj["Attribute"][0]["to_ids"] is False


def test_normalized_dates_on_registrar_and_registry_records(call):
    call.return_value.json.return_value = {
        "WhoisRecord": {
            "domainName": "example.org",
            "createdDate": "04-Apr-2020",
            "createdDateNormalized": "2020-04-04 12:00:00 UTC",
            "registryData": {"expiresDateNormalized": "2029-03-01 03:00:00 UTC"},
        }
    }
    (obj,) = module.handler(query())["results"]["Object"]
    fields = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert fields["creation-date"] == "2020-04-04T12:00:00+00:00"
    assert fields["expiration-date"] == "2029-03-01T03:00:00+00:00"
    assert "first_seen" not in obj and "last_seen" not in obj


@pytest.mark.parametrize(
    "field,relation",
    [
        ("createdDate", "creation-date"),
        ("updatedDate", "modification-date"),
        ("expiresDate", "expiration-date"),
    ],
)
@pytest.mark.parametrize("registry_only", [False, True])
def test_normalized_dates_alone_produce_a_whois_object(call, field, relation, registry_only):
    details = {
        "domainName": "EXAMPLE.ORG.",
        field: "04-Apr-2020",
        field + "Normalized": "2020-04-04 12:34:56 UTC",
        "audit": {"createdDate": "2024-01-01 10:00:00 UTC", "updatedDate": "2024-01-02 10:00:00 UTC"},
    }
    call.return_value.json.return_value = {"WhoisRecord": {"registryData": details} if registry_only else details}
    (obj,) = module.handler(query())["results"]["Object"]
    assert obj["name"] == "whois"
    assert {a["object_relation"]: a["value"] for a in obj["Attribute"]} == {
        "domain": "example.org",
        relation: "2020-04-04T12:34:56+00:00",
    }
    assert "first_seen" not in obj and "last_seen" not in obj


def test_prefer_normalized_values_then_fall_back_per_field(call):
    call.return_value.json.return_value = {
        "WhoisRecord": {
            "domainName": "example.org",
            "registrarName": "  ",
            "createdDateNormalized": "2020-04-04 08:00:00 UTC",
            "createdDate": "2020-04-04T03:00:00Z",
            "updatedDateNormalized": "invalid",
            "updatedDate": "20240405",
            "expiresDateNormalized": "invalid",
            "registryData": {
                "registrarName": "Registry registrar",
                "createdDateNormalized": "2020-04-04 09:00:00 UTC",
                "updatedDateNormalized": "2024-04-05 13:15:00 UTC",
                "expiresDate": "2029-03-01T04:00:00+01:00",
            },
        }
    }
    (obj,) = module.handler(query())["results"]["Object"]
    fields = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert fields["registrar"] == "Registry registrar"
    assert fields["creation-date"] == "2020-04-04T08:00:00+00:00"
    assert fields["modification-date"] == "2024-04-05T13:15:00+00:00"
    assert fields["expiration-date"] == "2029-03-01T03:00:00+00:00"


def test_compact_dates_are_calendar_dates_and_invalid_values_are_omitted(call):
    call.return_value.json.return_value = {
        "WhoisRecord": {
            "domainName": "example.org",
            "updatedDate": "20240405",
            "createdDate": "20240231",
            "expiresDate": "0",
        }
    }
    (obj,) = module.handler(query())["results"]["Object"]
    assert {a["object_relation"]: a["value"] for a in obj["Attribute"]} == {
        "domain": "example.org",
        "modification-date": "2024-04-05T00:00:00+00:00",
    }


@pytest.mark.parametrize(
    "record",
    [
        {"domainName": "example.org", "registryData": {"domainName": "other.org"}},
        {"domainName": "other.org", "registryData": {"domainName": "example.org"}},
        {"registryData": {"registrarName": "Unverified"}},
        {"domainName": "example.org", "registryData": []},
    ],
)
def test_reject_unverified_or_conflicting_registry_data(call, record):
    call.return_value.json.return_value = {"WhoisRecord": record}
    assert "error" in module.handler(query())


def test_throttling_is_not_a_negative_lookup(call):
    record = {"domainName": "example.org", "dataError": "NO_DATA"}
    call.return_value.json.return_value = {"WhoisRecord": record}
    assert "Retry" in module.handler(query())["error"]
    record["registryData"] = {"updatedDateNormalized": "2024-04-05 13:15:00 UTC"}
    (obj,) = module.handler(query())["results"]["Object"]
    assert obj["name"] == "whois"
