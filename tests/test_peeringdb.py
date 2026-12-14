import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import peeringdb as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="as64500", kind="AS", config=None):
    return json.dumps(
        {"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": {} if config is None else config}
    )


@pytest.fixture
def call():
    with patch.object(module.requests, "get") as call:
        call.return_value.status_code = 200
        yield call


def test_expansion(call):
    call.return_value.json.return_value = {"data": [{"asn": 64500, "name": "Example", "info_type": "Content"}]}
    results = module.handler(query())["results"]
    call.assert_called_once()
    params = call.call_args.kwargs
    assert params["timeout"] and params["allow_redirects"] is False
    assert results["Attribute"][0]["uuid"] == UUID
    (obj,) = results["Object"]
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert all(a["to_ids"] is False for a in obj["Attribute"])
    fields = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert params["params"] == {"asn": 64500, "depth": 0, "fields": "asn,name,info_type"}
    assert obj["name"] == "asn"
    assert fields == {"asn": "AS64500", "name": "Example", "description": "Content"}


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="AS4294967296"))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {"data": [{"asn": 11, "name": "Different network"}]}
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_no_match_preserves_source(call):
    call.return_value.json.return_value = {"data": []}
    result = module.handler(query())["results"]
    assert result["Object"] == [] and result["Attribute"][0]["uuid"] == UUID
