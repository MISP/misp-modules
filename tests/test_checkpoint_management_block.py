import json
from unittest.mock import Mock, patch

import pytest

from misp_modules.modules.action_mod import checkpoint_management_block as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "192.0.2.45"
ORIGIN = "https://console.example.org"


def run(operation="block", target=TARGET, **params):
    return module.handler(
        json.dumps(
            {
                "data": [{"Event": {"uuid": EVENT}}],
                "params": {"operation": operation, "value": target, **params},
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


GROUP = "f84ad47a-5e12-4738-9384-4823aa8ee1b3"
HOST = "e09cb039-563f-41a6-a2dd-0c71cb6eaed9"
TASK = "594b3d16-41ce-4a80-b2ce-c8300c7ca755"
NAME = "misp-ip4-c000022d"
SID = "fixture-session"


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("CHECKPOINT_MANAGEMENT_URL", ORIGIN)
    monkeypatch.setenv("CHECKPOINT_MANAGEMENT_GROUP_UID", GROUP)
    monkeypatch.setenv("CHECKPOINT_MANAGEMENT_API_KEY", "fixture-key")


def _response(body, code=200):
    return Mock(status_code=code, json=Mock(return_value=body))


@pytest.mark.parametrize(("operation", "delta"), [("block", "add"), ("unblock", "remove")])
def test_scoped_group_update_and_publish(settings, operation, delta):
    calls = [_response({"sid": SID}), _response({"uid": GROUP, "members": [] if delta == "add" else [{"uid": HOST}]})]
    if delta == "add":
        calls.append(_response({"code": "generic_err_object_not_found"}, 404))
    calls.extend(
        [
            _response({"uid": HOST, "name": NAME, "ipv4-address": TARGET}),
            _response({"uid": GROUP}),
            _response({"task-id": TASK}),
            _response({}),
        ]
    )
    with patch.object(module.requests, "post", side_effect=calls) as post:
        result = run(operation, dry_run=False)
    assert assert_annotation(result, "publish_requested")["task_id"] == TASK
    names = [c.args[0].rsplit("/", 1)[-1] for c in post.call_args_list]
    assert names == ["login", "show-group", "show-host"] + (["add-host"] if delta == "add" else []) + [
        "set-group",
        "publish",
        "logout",
    ]
    assert post.call_args_list[-3].kwargs["json"] == {"uid": GROUP, "members": {delta: [HOST]}}
    assert all(c.kwargs["allow_redirects"] is False for c in post.call_args_list)
    assert SID not in json.dumps(result)


def test_failure_discards_unpublished_session(settings):
    calls = [
        _response({"sid": SID}),
        _response({"uid": GROUP, "members": []}),
        _response({"uid": HOST, "name": NAME, "ipv4-address": TARGET}),
        _response({}, 403),
        _response({}),
        _response({}),
    ]
    with patch.object(module.requests, "post", side_effect=calls) as post:
        assert "HTTP 403" in run(dry_run=False)["error"]
    assert [c.args[0].rsplit("/", 1)[-1] for c in post.call_args_list][-2:] == ["discard", "logout"]


def test_preconfigured_exclusions_prevent_changes(settings, monkeypatch):
    monkeypatch.setenv("CHECKPOINT_MANAGEMENT_EXCLUDED_NETWORKS", "192.0.2.0/24")
    with patch.object(module.requests, "post") as post:
        assert "exclusion" in run(dry_run=False)["error"]
        post.assert_not_called()
