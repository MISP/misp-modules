import json
from unittest.mock import Mock, patch

import pytest

from misp_modules.modules.action_mod import cisco_umbrella_enforcement as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "example.org"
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


LIST_ID = "167"
DEST = "554"
HOST = TARGET


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("CISCO_UMBRELLA_BLOCK_LIST_ID", LIST_ID)
    monkeypatch.setenv("CISCO_UMBRELLA_ENFORCEMENT_KEY", "fixture-key")
    monkeypatch.setenv("CISCO_UMBRELLA_ENFORCEMENT_SECRET", "fixture-secret")


def _response(body, code=200):
    return Mock(status_code=code, json=Mock(return_value=body))


def _login(access="block"):
    return [_response({"access_token": "fixture-token"}), _response({"data": {"id": int(LIST_ID), "access": access}})]


def _rows(*rows):
    return _response({"data": list(rows), "meta": {"total": len(rows)}})


def test_blocks_domain_from_url_without_publishing_path(settings):
    calls = _login() + [_rows(), _response({"data": []}, 201), _rows({"id": DEST, "destination": HOST})]
    with patch.object(module.requests, "request", side_effect=calls) as request:
        result = run(target="https://Example.org/path?private=value", dry_run=False)
    assert assert_annotation(result, "blocked")["target"] == HOST
    sent = request.call_args_list[3]
    assert sent.args == ("POST", f"https://api.umbrella.com/policies/v2/destinationlists/{LIST_ID}/destinations")
    assert sent.kwargs["json"] == [{"destination": HOST, "comment": f"MISP event {EVENT}"}]
    assert "private" not in str(request.call_args_list)


def test_removes_only_the_unique_managed_destination(settings):
    row = {"id": DEST, "destination": HOST, "comment": f"MISP event {EVENT}"}
    with patch.object(
        module.requests, "request", side_effect=_login() + [_rows(row), _response({}, 204), _rows()]
    ) as request:
        assert_annotation(run("unblock", dry_run=False), "removed")
    assert request.call_args_list[3].kwargs["json"] == [int(DEST)]
    with patch.object(
        module.requests, "request", side_effect=_login() + [_rows(dict(row, comment="external"))]
    ) as request:
        assert "unique managed entry" in run("unblock", dry_run=False)["error"]
    assert request.call_count == 3


def test_rejects_nonblocking_lists_and_unconfirmed_additions(settings):
    with patch.object(module.requests, "request", side_effect=_login("allow")) as request:
        assert "block destination list" in run(dry_run=False)["error"]
    assert request.call_count == 2
    with patch.object(module.requests, "request", side_effect=_login() + [_rows(), _response({}, 201), _rows()]):
        assert "did not confirm" in run(dry_run=False)["error"]
