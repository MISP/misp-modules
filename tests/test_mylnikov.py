import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import mylnikov as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="02-00-00-00-00-ab", kind="mac-address", config=None):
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
    call.return_value.json.return_value = {"result": 200, "data": {"lat": "0", "lon": 12.5, "range": 125}}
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
    assert params["params"] == {"v": "1.1", "data": "open", "bssid": "02:00:00:00:00:AB"}
    assert obj["name"] == "geolocation"
    assert fields == {"latitude": 0.0, "longitude": 12.5, "accuracy-radius": 0.125}


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="02:00:00"))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {"result": 200, "data": {"lat": 91, "lon": 5}}
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_no_match_preserves_source(call):
    call.return_value.json.return_value = {"result": 404}
    result = module.handler(query())["results"]
    (obj,) = result["Object"]
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == result["Attribute"][0]["uuid"] == UUID
    assert obj["Attribute"][0]["value"] == "Mylnikov returned no location for this BSSID."
    assert obj["Attribute"][0]["to_ids"] is False
