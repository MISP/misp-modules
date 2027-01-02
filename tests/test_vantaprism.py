import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import vantaprism

SOURCE_UUID = "4f1d2b6e-2a51-4c3d-9a2f-6a7d3c9e1b20"
TEMPLATE_UUID = "df7f19bc-a091-47a0-8d6c-cbda52155c21"


def _data(**changes):
    return {
        "domain": "example.com",
        "totals": {"machines": 14, "employee_machines": 2, "user_machines": 12, "credentials": 40},
        "last_employee_compromised": "2026-03-01",
        "last_user_compromised": "2026-03-05",
        "employee_urls": [{"url": "https://excluded-url-marker.example.com", "machines": 1}],
        "subdomains": ["excluded-subdomain-marker.example.com"],
        **changes,
    }


def _query(value="example.com", kind="domain", **config):
    return json.dumps(
        {"attribute": {"type": kind, "value": value, "uuid": SOURCE_UUID, "to_ids": True}, "config": config}
    )


def _response(data=None, status=200, payload=None):
    body = {"data": data, "nextCursor": None} if payload is None else payload
    return Mock(status_code=status, **{"json.return_value": body})


def _run(query, response):
    with patch.object(vantaprism.requests, "get", return_value=response) as get:
        return vantaprism.handler(query), get


def _fields(result):
    (obj,) = result["results"]["Object"]
    return {field["object_relation"]: (field["type"], field["value"]) for field in obj["Attribute"]}


def test_domain_returns_only_typed_aggregate_fields():
    result, get = _run(_query("Example.COM."), _response(_data()))
    get.assert_called_once_with(
        "https://api.vantaprism.io/v1/osint/domain",
        params={"value": "example.com"},
        headers={"Accept": "application/json", "User-Agent": "misp-modules"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    (original,) = result["results"]["Attribute"]
    assert (original["uuid"], original["value"], original["to_ids"]) == (SOURCE_UUID, "Example.COM.", True)
    (obj,) = result["results"]["Object"]
    assert (obj["name"], obj["template_uuid"]) == ("domain-infostealer-exposure", TEMPLATE_UUID)
    (reference,) = obj["ObjectReference"]
    assert (reference["relationship_type"], reference["referenced_uuid"]) == ("describes", SOURCE_UUID)
    assert all(field["to_ids"] is False for field in obj["Attribute"])
    fields = _fields(result)
    assert set(fields) == {
        "domain",
        "source",
        "reference",
        "compromised-employees",
        "compromised-users",
        "last-employee-compromised",
        "last-user-compromised",
    }
    assert fields["domain"] == ("domain", "example.com")
    assert fields["source"] == ("text", "VantaPrism")
    assert int(fields["compromised-employees"][1]) == 2
    assert int(fields["compromised-users"][1]) == 12
    assert fields["last-employee-compromised"] == ("datetime", "2026-03-01T00:00:00+00:00")
    assert fields["last-user-compromised"] == ("datetime", "2026-03-05T00:00:00+00:00")
    assert "excluded-" not in json.dumps(result)


@pytest.mark.parametrize(
    ("employee", "user", "expected"),
    [
        ("2026-03-01", "2026-03-05", "2026-03-05T00:00:00+00:00"),
        ("2026-03-09", "2026-03-05", "2026-03-09T00:00:00+00:00"),
        (None, "2026-03-05", "2026-03-05T00:00:00+00:00"),
        (None, None, None),
    ],
)
def test_last_seen_is_the_most_recent_compromise_date(employee, user, expected):
    data = _data(last_employee_compromised=employee, last_user_compromised=user)
    result, _ = _run(_query(), _response(data))
    (obj,) = result["results"]["Object"]
    assert obj.get("last_seen") == expected
    assert "first_seen" not in obj


def test_hostname_is_described_by_its_registrable_domain():
    result, get = _run(_query("vpn.example.com", kind="hostname"), _response(_data()))
    assert get.call_args.kwargs["params"] == {"value": "vpn.example.com"}
    assert _fields(result)["domain"] == ("domain", "example.com")


def test_api_key_is_optional_and_sent_only_when_set():
    for key, expected in ((" fixture-key ", "fixture-key"), (" ", None), (None, None)):
        _, get = _run(_query(api_key=key), _response(_data()))
        assert get.call_args.kwargs["headers"].get("api-key") == expected


def test_missing_dates_are_omitted_and_zero_is_retained():
    data = _data(totals={"employee_machines": 0, "user_machines": 3}, last_employee_compromised=None)
    result, _ = _run(_query(), _response(data))
    fields = _fields(result)
    assert int(fields["compromised-employees"][1]) == 0
    assert "last-employee-compromised" not in fields


@pytest.mark.parametrize(
    "query",
    [
        _query("https://example.com/"),
        _query("192.0.2.1"),
        _query("localhost"),
        _query(kind="url"),
        json.dumps({"config": {}}),
        "not json",
    ],
)
def test_invalid_inputs_do_not_contact_the_api(query):
    result, get = _run(query, _response(_data()))
    assert "error" in result
    get.assert_not_called()


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (_response(None), "no public record"),
        (_response(payload={"unexpected": 1}), "invalid answer"),
        (_response(payload=[]), "invalid answer"),
        (_response(["unexpected"]), "invalid answer"),
        (_response(_data(domain="other.example")), "invalid answer"),
        (_response(_data(domain="ample.com")), "invalid answer"),
        (_response(_data(totals=None)), "invalid answer"),
        (_response(_data(totals={"employee_machines": -1, "user_machines": 1})), "invalid count"),
        (_response(_data(totals={"employee_machines": True, "user_machines": 1})), "invalid count"),
        (_response(_data(last_user_compromised="yesterday")), "invalid date"),
    ],
)
def test_unusable_answers_do_not_create_objects(response, message):
    result, _ = _run(_query(), response)
    assert message in result["error"]
    assert "results" not in result


@pytest.mark.parametrize("status", [302, 400, 401, 403, 429, 500])
def test_http_errors_do_not_expose_provider_payload(status):
    response = _response(status=status, payload={"error": "excluded-provider-error"})
    result, _ = _run(_query(), response)
    assert f"HTTP {status}" in result["error"]
    assert "excluded-provider-error" not in result["error"]
    response.json.assert_not_called()


def test_connection_errors_and_invalid_json_are_reported():
    with patch.object(vantaprism.requests, "get", side_effect=requests.ConnectionError("excluded-detail")):
        assert vantaprism.handler(_query()) == {"error": "The VantaPrism request failed or timed out."}
    broken = Mock(status_code=200, **{"json.side_effect": ValueError("excluded-detail")})
    assert _run(_query(), broken)[0] == {"error": "VantaPrism returned invalid JSON."}
