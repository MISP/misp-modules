import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import youtube_video as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="https://www.youtube.com/watch?v=abc_123-XyZ&list=private", kind="url", config=None):
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": UUID},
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
    call.return_value.json.return_value = {
        "items": [{"id": "abc_123-XyZ", "snippet": {"title": "Example", "publishedAt": "2020-03-01T10:00:00Z"}}]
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
    assert params["headers"]["X-Goog-Api-Key"] == "test-secret"
    assert params["params"]["id"] == "abc_123-XyZ" and "private" not in str(call.call_args)
    assert fields["text"] == "YouTube video abc_123-XyZ: Example"
    assert fields["creation-date"] == "2020-03-01T10:00:00+00:00"


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="https://example.org/watch?v=abc_123-XyZ"))
    call.assert_not_called()


def test_credentials_required_before_lookup(call):
    assert "error" in module.handler(query(config={}))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {"items": [{"id": "differentID"}]}
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_no_match_preserves_source(call):
    call.return_value.json.return_value = {"items": []}
    result = module.handler(query())["results"]
    (obj,) = result["Object"]
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == result["Attribute"][0]["uuid"] == UUID
    assert obj["Attribute"][0]["value"] == "YouTube returned no public video for this link."
    assert obj["Attribute"][0]["to_ids"] is False


def test_short_link_and_duplicate_ids(call):
    assert "error" in module.handler(query("https://youtube.com/watch?v=abc_123-XyZ&v=abc_123-XyZ"))
    call.assert_not_called()
    call.return_value.json.return_value = {"items": []}
    assert "results" in module.handler(query("https://youtu.be/abc_123-XyZ?t=12"))
    assert call.call_args.kwargs["params"]["id"] == "abc_123-XyZ"
