import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import serpapi_search as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="Emotet", kind="malware-type", config=None):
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
        "search_metadata": {"status": "Success"},
        "organic_results": [
            {"title": "Example report", "link": "https://example.org/report"},
            {"title": "Invalid", "link": "data:,bad"},
        ],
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
    assert params["params"] == {"engine": "google", "q": '"Emotet"', "api_key": "test-secret"}
    assert fields["ref"] == "https://example.org/report"
    assert "Example report" in fields["text"] and "Invalid" not in fields["text"]


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="site:example.org"))
    call.assert_not_called()


def test_credentials_required_before_lookup(call):
    assert "error" in module.handler(query(config={}))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = {"search_metadata": {"status": "Error"}, "error": "test-secret"}
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


@pytest.mark.parametrize(
    "payload",
    [
        {"organic_results": []},
        {
            "search_information": {"organic_results_state": "Fully empty"},
            "error": "Google hasn't returned any results for this query.",
        },
        {"organic_results": [], "error": "Google hasn't returned any results for this query."},
    ],
)
def test_no_match_preserves_source(call, payload):
    call.return_value.json.return_value = {"search_metadata": {"status": "Success"}, **payload}
    request = json.loads(query())
    request["attribute"]["last_seen"] = "2024-01-01T04:30:00+02:00"
    result = module.handler(json.dumps(request))["results"]
    (obj,) = result["Object"]
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == result["Attribute"][0]["uuid"] == UUID
    assert obj["Attribute"][0]["value"] == "SerpApi returned no organic references."
    assert obj["Attribute"][0]["to_ids"] is False
    assert obj["last_seen"] == "2024-01-01T02:30:00+00:00" and "first_seen" not in obj
    assert len(obj["Attribute"]) == 1


@pytest.mark.parametrize(
    "status,payload",
    [
        ("Error", {"error": "Google hasn't returned any results for this query."}),
        ("Processing", {"organic_results": []}),
        ("Success", {"error": "Invalid API key test-secret"}),
        ("Success", {"organic_results": None}),
        (
            "Success",
            {
                "error": "Google hasn't returned any results for this query.",
                "organic_results": [{"title": "Report", "link": "https://example.org/report"}],
            },
        ),
    ],
)
def test_failures_are_not_empty_searches(call, status, payload):
    call.return_value.json.return_value = {"search_metadata": {"status": status}, **payload}
    result = module.handler(query())
    assert "error" in result and "results" not in result
    assert "test-secret" not in result["error"]
