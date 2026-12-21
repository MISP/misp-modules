import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import nano_wallet as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
ADDRESS = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"


def query(value=ADDRESS, kind="text"):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": {}})


@pytest.fixture
def call():
    with patch.object(module.requests, "post") as call:
        call.return_value.status_code = 200
        yield call


@pytest.mark.parametrize("dated", [False, True])
def test_expansion(call, dated):
    call.return_value.json.side_effect = [
        {"balance": "325586539664609129644855132177", "block_count": "44", "modified_timestamp": "1598514077"},
        {"history": [{"local_timestamp": "1575909487", "type": "receive"}]},
    ]
    request = json.loads(query())
    if dated:
        request["attribute"].update(first_seen="2023-01-01T04:00:00+02:00", last_seen="2023-01-05T05:30:00+01:00")
    results = module.handler(json.dumps(request))["results"]
    assert call.call_count == 2
    for invocation in call.call_args_list:
        assert invocation.kwargs["timeout"] and invocation.kwargs["allow_redirects"] is False
    assert results["Attribute"][0]["uuid"] == UUID
    (obj,) = results["Object"]
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert all(a["to_ids"] is False for a in obj["Attribute"])
    fields = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert call.call_args_list[0].kwargs["json"] == {"action": "account_info", "account": ADDRESS}
    assert call.call_args_list[1].kwargs["json"] == {
        "action": "account_history",
        "account": ADDRESS,
        "count": "1",
        "reverse": True,
    }
    assert obj["name"] == "coin-address"
    assert fields["address-crypto"] == ADDRESS and fields["symbol"] == "XNO"
    assert fields["current-balance"] == "0.325586539664609129644855132177"
    assert fields["total-transactions"] == "44"
    assert obj["first_seen"] == "2019-12-09T16:38:07+00:00"
    assert obj["last_seen"] == "2020-08-27T07:41:17+00:00"


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="nano_123"))
    assert "error" in module.handler(query(value=ADDRESS[:-1] + "1"))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {"error": "Account not found"}
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_legacy_xrb_normalizes_only_the_lookup(call):
    value = "xrb_" + ADDRESS[5:]
    call.return_value.json.side_effect = [
        {"balance": "1", "block_count": "1", "modified_timestamp": "1700000000"},
        {"history": [{"local_timestamp": "1600000000"}]},
    ]
    results = module.handler(query(value))["results"]
    assert call.call_args_list[0].kwargs["json"]["account"] == ADDRESS
    assert results["Attribute"][0]["value"] == value
    fields = {a["object_relation"]: a["value"] for a in results["Object"][0]["Attribute"]}
    assert fields["address-crypto"] == value
    assert fields["current-balance"] == "0.000000000000000000000000000001"


def test_partial_activity_and_inherited_window(call):
    call.return_value.json.side_effect = [
        {"balance": "0", "block_count": "0", "modified_timestamp": "1700000000"},
        {"history": []},
    ]
    request = json.loads(query())
    request["attribute"].update(first_seen="2023-01-01T04:00:00+02:00", last_seen="2023-01-05T05:30:00+01:00")
    obj = module.handler(json.dumps(request))["results"]["Object"][0]
    assert "first_seen" not in obj
    assert obj["last_seen"] == "2023-11-14T22:13:20+00:00"
    call.return_value.json.side_effect = [
        {"balance": "0", "block_count": "0"},
        {"history": []},
    ]
    obj = module.handler(json.dumps(request))["results"]["Object"][0]
    assert obj["first_seen"] == "2023-01-01T02:00:00+00:00"
    assert obj["last_seen"] == "2023-01-05T04:30:00+00:00"


def test_unknown_local_timestamp_is_not_a_date(call):
    call.return_value.json.side_effect = [
        {"balance": "0", "block_count": "2", "modified_timestamp": "1700000000"},
        {"history": [{"local_timestamp": "0", "type": "open"}]},
    ]
    obj = module.handler(query())["results"]["Object"][0]
    assert "first_seen" not in obj
    assert obj["last_seen"] == "2023-11-14T22:13:20+00:00"
