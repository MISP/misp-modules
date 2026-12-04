import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import hudson_rock_cavalier as cavalier

SOURCE_UUID = "4f1d2b6e-2a51-4c3d-9a2f-6a7d3c9e1b20"
TEMPLATE_UUID = "df7f19bc-a091-47a0-8d6c-cbda52155c21"
API_PAYLOAD = {
    "data": [
        {"domain": "other.example", "compromised_users": 53},
        {
            "domain": "xn--bcher-kva.example",
            "compromised_employees": 0,
            "compromised_users": 12.0,
            "last_employee_compromised": "2026-03-01T04:05:06.123Z",
            "last_employee_uploaded": "2026-03-02T09:00:00+02:00",
            "last_user_compromised": "2026-03-05T06:00:00Z",
            "last_user_uploaded": "2026-03-06T08:00:00Z",
            "sensitive_applications": ["excluded-application-marker"],
            "fortinet": {"credentials": [{"username": "excluded-record-marker"}]},
        },
    ],
    "nextCursor": "unused-cursor",
}


def _query(value="Bücher.Example.", kind="domain", **config):
    settings = {"api_key": " fixture-key ", "allowed_domains": " example.com, BÜCHER.Example. ", **config}
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": SOURCE_UUID, "to_ids": True},
            "config": settings,
        }
    )


def _response(payload=None, status=200):
    return Mock(status_code=status, **{"json.return_value": API_PAYLOAD if payload is None else payload})


def test_exact_domain_returns_only_typed_aggregate_fields():
    with patch.object(cavalier.requests, "post", return_value=_response()) as post:
        result = cavalier.handler(_query())
    post.assert_called_once_with(
        "https://api.hudsonrock.com/json/v3/search-by-domain/overview",
        headers={"api-key": "fixture-key"},
        json={"domains": ["xn--bcher-kva.example"]},
        timeout=(5, 25),
        allow_redirects=False,
    )
    (original,) = result["results"]["Attribute"]
    assert original["uuid"] == SOURCE_UUID
    assert original["value"] == "Bücher.Example."
    assert original["to_ids"] is True
    (obj,) = result["results"]["Object"]
    assert (obj["name"], obj["template_uuid"], int(obj["template_version"])) == (
        "domain-infostealer-exposure",
        TEMPLATE_UUID,
        1,
    )
    (reference,) = obj["ObjectReference"]
    assert reference["relationship_type"] == "describes"
    assert reference["referenced_uuid"] == SOURCE_UUID
    assert all(field["to_ids"] is False for field in obj["Attribute"])
    fields = {field["object_relation"]: (field["type"], field["value"]) for field in obj["Attribute"]}
    assert set(fields) == {
        "domain",
        "source",
        "reference",
        "compromised-employees",
        "compromised-users",
        "last-employee-compromised",
        "last-employee-uploaded",
        "last-user-compromised",
        "last-user-uploaded",
    }
    assert fields["domain"] == ("domain", "xn--bcher-kva.example")
    assert fields["source"] == ("text", "Hudson Rock Cavalier")
    assert fields["reference"] == ("link", "https://docs.hudsonrock.com/reference/domains-overview")
    assert fields["compromised-employees"][0] == fields["compromised-users"][0] == "counter"
    assert int(fields["compromised-employees"][1]) == 0
    assert int(fields["compromised-users"][1]) == 12
    assert fields["last-employee-compromised"] == ("datetime", "2026-03-01T04:05:06.123000+00:00")
    assert fields["last-employee-uploaded"] == ("datetime", "2026-03-02T07:00:00+00:00")
    assert fields["last-user-compromised"] == ("datetime", "2026-03-05T06:00:00+00:00")
    assert fields["last-user-uploaded"] == ("datetime", "2026-03-06T08:00:00+00:00")
    assert "excluded-" not in json.dumps(result)


@pytest.mark.parametrize(
    "query",
    [
        _query("other.example"),
        _query("vpn.example.com"),
        _query("example.com", allowed_domains=None),
        _query("example.com", allowed_domains="example.com,*.other.example"),
        _query("https://example.com/"),
        _query("192.0.2.1"),
        _query("example.com", kind="hostname"),
        _query("example.com", api_key=" "),
    ],
)
def test_out_of_scope_or_invalid_inputs_do_not_contact_cavalier(query):
    with patch.object(cavalier.requests, "post") as post:
        assert "error" in cavalier.handler(query)
    post.assert_not_called()


def test_missing_dates_are_omitted_and_zero_is_retained():
    payload = {"data": [{"domain": "example.com", "compromised_users": 0, "last_user_compromised": None}]}
    with patch.object(cavalier.requests, "post", return_value=_response(payload)):
        result = cavalier.handler(_query("example.com"))
    (obj,) = result["results"]["Object"]
    fields = {field["object_relation"]: field["value"] for field in obj["Attribute"]}
    assert set(fields) == {"domain", "source", "reference", "compromised-users"}
    assert int(fields["compromised-users"]) == 0


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"data": [{"domain": "other.example", "compromised_users": 1}]}, "no overview"),
        ({"data": [{"domain": "example.com"}, {"domain": "EXAMPLE.COM"}]}, "multiple overviews"),
        ({"data": [{"domain": "example.com", "sensitive_applications": ["unused"]}]}, "no aggregate statistics"),
        ({"data": [{"domain": "example.com", "compromised_employees": -1}]}, "invalid aggregate count"),
        ({"data": [{"domain": "example.com", "compromised_users": True}]}, "invalid aggregate count"),
        ({"data": [{"domain": "example.com", "last_user_compromised": "2026-03-01"}]}, "invalid aggregate date"),
        ({"data": {"compromised_users": 42}}, "invalid domain overview"),
    ],
)
def test_unusable_results_do_not_create_exposure_objects(payload, message):
    with patch.object(cavalier.requests, "post", return_value=_response(payload)):
        result = cavalier.handler(_query("example.com"))
    assert message in result["error"]
    assert "results" not in result


@pytest.mark.parametrize("status", [302, 401, 403, 429, 500])
def test_http_errors_do_not_expose_provider_payload(status):
    response = _response({"message": "excluded-provider-error"}, status)
    with patch.object(cavalier.requests, "post", return_value=response):
        result = cavalier.handler(_query("example.com"))
    assert f"HTTP {status}" in result["error"]
    assert "excluded-provider-error" not in result["error"]
    response.json.assert_not_called()


def test_timeout_does_not_expose_request_details():
    with patch.object(cavalier.requests, "post", side_effect=requests.Timeout("fixture-key")):
        result = cavalier.handler(_query("example.com"))
    assert result == {"error": "The Cavalier request failed or timed out."}
