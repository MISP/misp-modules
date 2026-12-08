import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import binalyze_air_response as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "asset-45"
ORIGIN = "https://console.example.org"


def run(operation="isolate", target=TARGET, **params):
    return module.handler(
        json.dumps(
            {
                "data": [{"Event": {"uuid": EVENT}}],
                "params": {"operation": operation, "asset_id": target, **params},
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
    for key, value in {
        "URL": ORIGIN,
        "API_TOKEN": "fixture-token",
        "ORGANIZATION_ID": "33",
        "CASE_ID": "case-123",
    }.items():
        monkeypatch.setenv(f"BINALYZE_AIR_{key}", value)


@pytest.mark.parametrize(("operation", "enabled"), [("isolate", True), ("release", False)])
def test_isolation_is_scoped_to_one_asset_and_organization(settings, operation, enabled):
    reply = Mock(status_code=200)
    reply.json.return_value = {"success": True, "result": [{"_id": "task-1", "organizationId": 33}], "errors": []}
    with patch.object(module.requests, "post", return_value=reply) as post:
        assert assert_annotation(run(operation, dry_run=False), "requested")["task_id"] == "task-1"
    post.assert_called_once_with(
        f"{ORIGIN}/api/public/assets/tasks/isolation",
        headers={"Authorization": "Bearer fixture-token", "Accept": "application/json"},
        json={
            "enabled": enabled,
            "assertions": {"failIfNumberOfAssetsGreaterThan": 1},
            "filter": {"includedEndpointIds": [TARGET], "organizationIds": [33]},
        },
        timeout=(5, 15),
        allow_redirects=False,
    )


def test_event_log_acquisition_uses_the_built_in_profile(settings):
    reply = Mock(status_code=201)
    reply.json.return_value = {"success": True, "result": [{"_id": "task-2", "organizationId": 33}]}
    with patch.object(module.requests, "post", return_value=reply) as post:
        assert assert_annotation(run("collect_event_logs", dry_run=False), "requested")["task_id"] == "task-2"
    assert post.call_args.args[0] == f"{ORIGIN}/api/public/acquisitions/acquire"
    payload = post.call_args.kwargs["json"]
    assert payload["acquisitionProfileId"] == "event-logs" and payload["caseId"] == "case-123"
    assert payload["taskConfig"]["choice"] == "use-policy"
    assert payload["filter"] == {"includedEndpointIds": [TARGET], "organizationIds": [33]}
    assert payload["assertions"] == {"failIfNumberOfAssetsGreaterThan": 1}
    assert payload["eventLogRecordsConfig"]["maxEventCount"] == 2000
    assert payload["droneConfig"]["enabled"] is False


@pytest.mark.parametrize(
    "body",
    [
        {"success": True, "result": []},
        {"success": False, "result": [{"taskId": "task-1", "endpointId": TARGET}]},
        {"success": True, "result": [{"taskId": "task-1", "endpointId": "different"}]},
        {"success": True, "result": [{"_id": "task-1", "organizationId": 34}]},
    ],
)
def test_failed_or_mismatched_tasks_are_errors(settings, body):
    with patch.object(module.requests, "post", return_value=Mock(status_code=200, json=Mock(return_value=body))):
        assert "error" in run(dry_run=False)
    with patch.object(module.requests, "post", side_effect=requests.Timeout("fixture-token")):
        assert "fixture-token" not in run(dry_run=False)["error"]
