import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import twilio_lookup as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="+12025550123", kind="phone-number", config=None):
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": UUID},
            "config": {"api_key_sid": "test-secret", "api_key_secret": "test-secret"} if config is None else config,
        }
    )


@pytest.fixture
def call():
    with patch.object(module.requests, "get") as call:
        call.return_value.status_code = 200
        yield call


@pytest.mark.parametrize("dated", [False, True])
def test_expansion(call, dated):
    call.return_value.json.return_value = {
        "phone_number": "+12025550123",
        "valid": True,
        "country_code": "US",
        "national_format": "(202) 555-0123",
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
    assert params["auth"] == ("test-secret", "test-secret")
    assert call.call_args.args[0] == "https://lookups.twilio.com/v2/PhoneNumbers/%2B12025550123"
    assert "params" not in params
    assert "National format" in fields["text"]
    assert obj["name"] == "phone-number"
    assert fields["phone-number"] == "+12025550123" and fields["country-code"] == "US"
    assert "test-secret" not in json.dumps(results)


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="local number"))
    call.assert_not_called()


def test_credentials_required_before_lookup(call):
    assert "error" in module.handler(query(config={}))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {
        "phone_number": "+12025550124",
        "valid": True,
        "country_code": "US",
        "national_format": "(202) 555-0123",
    }
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_negative_validation_is_explicit(call):
    call.return_value.json.return_value = {
        "phone_number": "+12025550123",
        "valid": False,
        "country_code": "US",
        "national_format": "(202) 555-0123",
    }
    (obj,) = module.handler(query())["results"]["Object"]
    assert any("invalid" in a["value"] for a in obj["Attribute"] if a["object_relation"] == "text")
