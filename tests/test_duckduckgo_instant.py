import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import duckduckgo_instant as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="Emotet", kind="malware-type", config=None):
    return json.dumps(
        {"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": {} if config is None else config}
    )


@pytest.fixture
def call():
    with patch.object(module.requests, "get") as call:
        call.return_value.status_code = 200
        yield call


def test_expansion(call):
    call.return_value.json.return_value = {"AbstractText": "Example description", "AbstractURL": "https://example.org/"}
    results = module.handler(query())["results"]
    call.assert_called_once()
    params = call.call_args.kwargs
    assert params["timeout"] and params["allow_redirects"] is False
    assert results["Attribute"][0]["uuid"] == UUID
    (obj,) = results["Object"]
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert all(a["to_ids"] is False for a in obj["Attribute"])
    fields = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert params["params"] == {"q": "Emotet", "format": "json", "no_html": 1, "skip_disambig": 1}
    assert fields == {"text": "Example description", "ref": "https://example.org/"}


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(
        query(
            value="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        )
    )
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = []
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_no_match_preserves_source(call):
    call.return_value.json.return_value = {"AbstractText": ""}
    result = module.handler(query())["results"]
    assert result["Object"] == [] and result["Attribute"][0]["uuid"] == UUID


def test_accepts_202_with_json_and_omits_non_web_references(call):
    call.return_value.status_code = 202
    call.return_value.json.return_value = {"AbstractText": "Example", "AbstractURL": "file:///local"}
    (obj,) = module.handler(query())["results"]["Object"]
    assert [a["object_relation"] for a in obj["Attribute"]] == ["text"]
