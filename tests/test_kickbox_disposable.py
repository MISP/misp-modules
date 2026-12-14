import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import kickbox_disposable as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="private+alias@EXAMPLE.org", kind="email-src", config=None):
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
    call.return_value.json.return_value = {"disposable": False}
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
    assert call.call_args.args == ("https://open.kickbox.com/v1/disposable/example.org",)
    assert "private" not in repr(call.call_args)
    assert fields["text"] == "Kickbox disposable domain (example.org): no"


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="user@host/path"))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {"disposable": "false"}
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_international_domain(call):
    call.return_value.json.return_value = {"disposable": True}
    result = module.handler(query("bücher.example.", kind="domain"))
    assert call.call_args.args[0].endswith("/xn--bcher-kva.example")
    assert result["results"]["Object"][0]["Attribute"][0]["value"].endswith(": yes")
