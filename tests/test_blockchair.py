import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import blockchair as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", kind="btc", config=None):
    return json.dumps(
        {"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": {} if config is None else config}
    )


@pytest.fixture
def call():
    with patch.object(module.requests, "get") as call:
        call.return_value.status_code = 200
        yield call


@pytest.mark.parametrize("dated", [False, True])
def test_expansion(call, dated):
    call.return_value.json.return_value = {
        "context": {"code": 200},
        "data": {
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": {
                "address": {
                    "balance": 1,
                    "spent": 0,
                    "received": 1,
                    "first_seen_receiving": "2024-01-02 00:00:00",
                    "last_seen_receiving": "2024-02-02 00:00:00",
                }
            }
        },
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
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert all(a["to_ids"] is False for a in obj["Attribute"])
    fields = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert params["params"] == {"limit": "0,0"}
    assert fields["balance_BTC"] == "0.00000001" and fields["BTC_sent"] == "0.00000000"
    assert obj["first_seen"].startswith("2024-01-02")
    assert obj["last_seen"].startswith("2024-02-02")


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="1bad"))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {"context": {"code": 430}, "data": None}
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_optional_key_is_not_echoed_in_errors(call):
    call.return_value.status_code = 403
    result = module.handler(query(config={"apikey": "private"}))
    assert call.call_args.kwargs["params"]["key"] == "private"
    assert "private" not in result["error"]


def test_uppercase_bech32_normalizes_only_the_lookup(call):
    value = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"
    call.return_value.json.return_value = {
        "context": {"code": 200},
        "data": {value.lower(): {"address": {"balance": 0, "received": 0, "spent": 0}}},
    }
    assert "error" in module.handler(query(value[:3] + value[3:].lower()))
    call.assert_not_called()
    request = json.loads(query(value))
    request["attribute"]["last_seen"] = "2024-01-01T00:00:00Z"
    results = module.handler(json.dumps(request))["results"]
    assert results["Object"][0]["last_seen"] == "2024-01-01T00:00:00+00:00"
    assert "first_seen" not in results["Object"][0]
    assert call.call_args.args[0].endswith(value.lower())
    assert results["Attribute"][0]["value"] == value


def test_partial_activity_and_inverted_provider_window(call):
    value = json.loads(query())["attribute"]["value"]
    record = {"balance": 0, "received": 0, "spent": 0, "last_seen_spending": "2024-01-03T02:00:00+02:00"}
    call.return_value.json.return_value = {"context": {"code": 200}, "data": {value: {"address": record}}}
    obj = module.handler(query())["results"]["Object"][0]
    assert "first_seen" not in obj and obj["last_seen"] == "2024-01-03T00:00:00+00:00"
    record["first_seen_receiving"] = "2024-02-01"
    obj = module.handler(query())["results"]["Object"][0]
    assert "last_seen" not in obj and obj["first_seen"].startswith("2024-02-01")
