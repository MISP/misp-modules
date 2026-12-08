import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import harfanglab_containment as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "0c56be59-e540-4ccc-a593-26ee959bf054"
ORIGIN = "https://console.example.org"


def run(operation="isolate", target=TARGET, **params):
    return module.handler(
        json.dumps(
            {
                "data": [{"Event": {"uuid": EVENT}}],
                "params": {"operation": operation, "agent_id": target, **params},
            }
        )
    )


def test_preview_and_invalid_input_make_no_api_calls():
    with patch.object(module.requests.sessions.Session, "request") as request:
        data = run()["data"]
        assert data["dry_run"] is True and data["target"] == TARGET
        assert "Object" not in data
        for result in (run("unknown"), run(target="bad/value"), run(dry_run="maybe"), run(url="https://example.net")):
            assert "error" in result
        request.assert_not_called()
    assert module.handler() is False
    assert module.version()["module-type"] == ["action"]
    assert module.introspection()["config"]["params"]["dry_run"]["value"] == "true"


def assert_annotation(result, status):
    data = result["data"]
    assert data["status"] == status and data["dry_run"] is False
    (obj,) = data["Object"]
    assert obj["name"] == "annotation" and obj["first_seen"] == obj["last_seen"]
    assert obj["ObjectReference"][0]["referenced_uuid"] == EVENT
    assert not any(attr["to_ids"] for attr in obj["Attribute"])
    annotation = json.loads(next(attr["value"] for attr in obj["Attribute"] if attr["object_relation"] == "text"))
    assert annotation["status"] == status and annotation["target"] == data["target"]
    return data


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("HARFANGLAB_URL", ORIGIN)
    monkeypatch.setenv("HARFANGLAB_API_TOKEN", "fixture-token")


@pytest.mark.parametrize(("operation", "path"), [("isolate", "isolate"), ("release", "deisolate")])
def test_requests_the_selected_containment_change(settings, operation, path):
    reply = Mock(status_code=200, json=Mock(return_value={"policy_not_allowed": []}))
    with patch.object(module.requests, "post", return_value=reply) as post:
        assert_annotation(run(operation, dry_run=False), "requested")
    post.assert_called_once_with(
        f"{ORIGIN}/api/data/endpoint/Agent/{TARGET}/{path}/",
        headers={"Authorization": "Token fixture-token", "Accept": "application/json"},
        timeout=(5, 15),
        allow_redirects=False,
    )


@pytest.mark.parametrize("isolated", [True, False])
def test_status_records_only_the_isolation_state(settings, isolated):
    body = {"isolation_state": isolated, "other": "local-sensitive-detail"}
    reply = Mock(status_code=200, json=Mock(return_value=body))
    with patch.object(module.requests, "get", return_value=reply) as get:
        result = run("status", dry_run=False)
    assert assert_annotation(result, "observed")["isolated"] is isolated
    assert "local-sensitive-detail" not in json.dumps(result)
    assert get.call_args.args == (f"{ORIGIN}/api/data/endpoint/Agent/{TARGET}/",)


def test_policy_refusal_and_transport_failure_are_errors(settings):
    reply = Mock(status_code=200, json=Mock(return_value={"policy_not_allowed": [TARGET]}))
    with patch.object(module.requests, "post", return_value=reply) as post:
        assert "policy declined" in run(dry_run=False)["error"]
        post.side_effect = requests.Timeout("fixture-token")
        assert "fixture-token" not in run(dry_run=False)["error"]
    with patch.object(module.requests, "get", return_value=Mock(status_code=200, json=Mock(return_value={}))) as get:
        assert "isolation state" in run("status", dry_run=False)["error"]
        get.assert_called_once()
