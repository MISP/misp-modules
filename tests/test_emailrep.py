import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.expansion import emailrep

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
ADDRESS = "research+case@example.org"
RECORD = {
    "email": ADDRESS,
    "reputation": "low",
    "suspicious": False,
    "references": 0,
    "details": {"first_seen": "02/03/2024", "last_seen": "2026-03-04", "blacklisted": False},
}


def query(value=ADDRESS, **config):
    return json.dumps({"attribute": {"type": "email-src", "value": value, "uuid": UUID}, "config": config})


def run(data=RECORD, status=200, **kwargs):
    reply = Mock(status_code=status)
    reply.json.return_value = data
    with patch.object(emailrep.requests, "get", return_value=reply) as get:
        result = emailrep.handler(query(**kwargs))
    return result, get


def test_context_and_provider_observation_fields_are_preserved():
    result, get = run(apikey="sample-key")
    get.assert_called_once_with(
        "https://emailrep.io/research%2Bcase%40example.org",
        headers={"User-Agent": "MISP-Modules/EmailRep", "Accept": "application/json", "Key": "sample-key"},
        timeout=(5, 15),
        allow_redirects=False,
    )
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "annotation" and obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert obj["first_seen"] == "2024-02-03T00:00:00+00:00" and obj["last_seen"] == "2026-03-04T00:00:00+00:00"
    metadata = json.loads(next(a["value"] for a in obj["Attribute"] if a["object_relation"] == "text"))
    assert metadata["suspicious"] is False and metadata["references"] == 0
    assert metadata["details"]["blacklisted"] is False


def test_never_and_invalid_dates_leave_bounds_unset():
    result, get = run(data=dict(RECORD, details={"first_seen": "never", "last_seen": "02/31/2026"}))
    (obj,) = result["results"]["Object"]
    assert "first_seen" not in obj and "last_seen" not in obj
    assert "Key" not in get.call_args.kwargs["headers"]


def test_bad_input_and_mismatched_response():
    result, get = run(value="example.org/data")
    assert "error" in result
    get.assert_not_called()
    assert "different email" in run(data=dict(RECORD, email="other@example.org"))[0]["error"]


def test_miss_preserves_attribute_and_provider_errors_are_sanitized():
    result, _ = run(status=404)
    assert result["results"]["Object"] == [] and result["results"]["Attribute"][0]["uuid"] == UUID
    assert run(status=429)[0] == {"error": "EmailRep returned HTTP 429."}
    with patch.object(emailrep.requests, "get", side_effect=requests.Timeout("secret details")):
        assert emailrep.handler(query()) == {"error": "EmailRep request failed or returned invalid JSON."}
