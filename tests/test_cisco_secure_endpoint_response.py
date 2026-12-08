import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import cisco_secure_endpoint_response as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "0c56be59-e540-4ccc-a593-26ee959bf054"
ORIGIN = "https://console.example.org"


def run(operation="isolate", target=TARGET, **params):
    return module.handler(
        json.dumps(
            {
                "data": [{"Event": {"uuid": EVENT}}],
                "params": {"operation": operation, "target": target, **params},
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


SCD = "e09cb039-563f-41a6-a2dd-0c71cb6eaed9"
GROUP = "f84ad47a-5e12-4738-9384-4823aa8ee1b3"
DIGEST = "a" * 64


@pytest.fixture
def settings(monkeypatch):
    for key, value in {
        "URL": ORIGIN,
        "CLIENT_ID": "client",
        "API_KEY": "fixture-key",
        "GROUP_GUID": GROUP,
        "SCD_GUID": SCD,
    }.items():
        monkeypatch.setenv(f"CISCO_SECURE_ENDPOINT_{key}", value)


@pytest.mark.parametrize(
    ("operation", "method", "state", "status"),
    [
        ("isolate", "PUT", "pending_start", "requested"),
        ("release", "DELETE", "pending_stop", "requested"),
        ("status", "GET", "isolated", "observed"),
    ],
)
def test_connector_isolation_does_not_expose_vendor_unlock_code(settings, operation, method, state, status):
    reply = Mock(status_code=200)
    reply.json.return_value = {"data": {"available": True, "status": state, "unlock_code": "private-unlock"}}
    with patch.object(module.requests, "request", return_value=reply) as request:
        result = run(operation, dry_run=False)
    assert assert_annotation(result, status)["isolation_status"] == state
    assert "private-unlock" not in json.dumps(result)
    request.assert_called_once_with(
        method,
        f"{ORIGIN}/v1/computers/{TARGET}/isolation",
        auth=("client", "fixture-key"),
        headers={"Accept": "application/json"},
        json=None,
        timeout=(5, 15),
        allow_redirects=False,
    )


@pytest.mark.parametrize(
    ("operation", "method", "target", "path", "code", "payload", "status"),
    [
        ("move_group", "PATCH", TARGET, f"/v1/computers/{TARGET}", 202, {"group_guid": GROUP}, "requested"),
        (
            "block_hash",
            "POST",
            DIGEST.upper(),
            f"/v1/file_lists/{SCD}/files/{DIGEST}",
            201,
            {"description": f"MISP event {EVENT}"},
            "acknowledged",
        ),
        ("unblock_hash", "DELETE", DIGEST, f"/v1/file_lists/{SCD}/files/{DIGEST}", 200, None, "acknowledged"),
    ],
)
def test_uses_only_administrator_configured_groups_and_detection_lists(
    settings, operation, method, target, path, code, payload, status
):
    with patch.object(module.requests, "request", return_value=Mock(status_code=code)) as request:
        assert_annotation(run(operation, target, dry_run=False), status)
    assert request.call_args.args == (method, ORIGIN + path)
    assert request.call_args.kwargs["json"] == payload


def test_invalid_target_or_unconfirmed_call_does_not_report_success(settings):
    with patch.object(module.requests, "request") as request:
        assert "error" in run("block_hash", "a" * 40, dry_run=False)
        request.assert_not_called()
        request.return_value = Mock(status_code=302)
        assert "HTTP 302" in run(dry_run=False)["error"]
        request.return_value = Mock(status_code=200, json=Mock(return_value={"data": {}}))
        assert "isolation status" in run(dry_run=False)["error"]
        request.side_effect = requests.Timeout("fixture-key")
        assert "fixture-key" not in run(dry_run=False)["error"]
