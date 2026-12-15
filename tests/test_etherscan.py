import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import etherscan as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="0xabababababababababababababababababababab", kind="text", config=None):
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": UUID, "object_relation": "address-crypto"},
            "config": {"apikey": "test-secret"} if config is None else config,
        }
    )


@pytest.fixture
def call():
    with patch.object(module.requests, "get") as call:
        call.return_value.status_code = 200
        yield call


@pytest.mark.parametrize("dated", [False, True])
def test_expansion(call, dated):
    call.return_value.json.return_value = {"status": "1", "message": "OK", "result": "1250000000000000000"}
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
    assert params["params"] == {
        "chainid": "1",
        "module": "account",
        "action": "balance",
        "address": "0x" + "ab" * 20,
        "tag": "latest",
        "apikey": "test-secret",
    }
    assert obj["name"] == "coin-address"
    assert fields["address-crypto"] == "0x" + "ab" * 20 and fields["symbol"] == "ETH"
    assert float(fields["current-balance"]) == 1.25


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="0x1234"))
    call.assert_not_called()


def test_credentials_required_before_lookup(call):
    assert "error" in module.handler(query(config={}))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {"status": "0", "result": "Invalid API Key"}
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_do_not_send_unrelated_text(call):
    request = json.loads(query())
    del request["attribute"]["object_relation"]
    assert "error" in module.handler(json.dumps(request))
    call.assert_not_called()


def test_zero_balance(call):
    call.return_value.json.return_value = {"status": "1", "result": "0"}
    fields = module.handler(query())["results"]["Object"][0]["Attribute"]
    assert any(a["object_relation"] == "current-balance" and float(a["value"]) == 0 for a in fields)
