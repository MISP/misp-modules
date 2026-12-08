import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import zerofox_alert_action as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {"operation": "close", "alert_id": "42"}


def _call(preview=True, **params):
    return module.handler(
        json.dumps(
            {
                "data": {"Event": {"uuid": EVENT, "info": "do not send this event text"}},
                "params": {**PARAMS, **params, **({"dry_run": False} if not preview else {})},
            }
        )
    )


def _assert_receipt(result, status):
    assert "error" not in result, result
    assert result["result_key"] == "zerofox_alert_action"
    data = result["data"]
    assert data["status"] == status
    (annotation,) = data["Object"]
    assert annotation["name"] == "annotation"
    assert annotation["first_seen"] == annotation["last_seen"]
    assert annotation["first_seen"]
    assert annotation["ObjectReference"][0]["referenced_uuid"] == EVENT
    assert all(not attr["to_ids"] for attr in annotation["Attribute"])
    return data


def test_dry_run_and_reject_unexpected_parameters(monkeypatch):
    apply = Mock(side_effect=AssertionError("dry run must not execute"))
    monkeypatch.setattr(module, "_apply", apply)
    assert _call()["data"]["dry_run"] is True
    assert "Object" not in _call()["data"]
    assert "error" in _call(endpoint="https://attacker.example")
    assert "error" in _call(dry_run="maybe")
    assert "error" in module.handler(json.dumps({"data": {"Event": {"uuid": "invalid"}}, "params": PARAMS}))
    apply.assert_not_called()


def test_zerofox_close_and_takedown(monkeypatch):
    monkeypatch.setenv("ZEROFOX_API_TOKEN", "secret")
    post = Mock(return_value=Mock(status_code=200))
    monkeypatch.setattr(module.requests, "post", post)
    _assert_receipt(_call(False), "closed")
    post.assert_called_once_with(
        "https://api.zerofox.com/1.0/alerts/42/close/",
        headers={"Authorization": "Token secret"},
        timeout=(5, 30),
        allow_redirects=False,
    )
    _assert_receipt(_call(False, operation="request_takedown"), "takedown_requested")
    assert post.call_args.args[0].endswith("/42/request_takedown/")
    assert "error" in _call(False, alert_id="../42")
    assert "error" in _call(False, operation="delete")
    assert post.call_count == 2
    post.return_value.status_code = 403
    assert "403" in _call(False)["error"]
