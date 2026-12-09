import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import elastic_security_alert_status as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {"status": "closed", "alert_ids": "one"}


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
    assert result["result_key"] == "elastic_security_alert_status"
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


def test_alert_status_checks_full_bulk_acknowledgement(monkeypatch):
    monkeypatch.setenv("ELASTIC_SECURITY_URL", "https://kibana.example")
    monkeypatch.setenv("ELASTIC_SECURITY_API_KEY", "secret")
    monkeypatch.setenv("ELASTIC_SECURITY_SPACE_ID", "security")
    post = Mock(return_value=Mock(status_code=200, json=lambda: {"updated": 2, "failures": [], "version_conflicts": 0}))
    monkeypatch.setattr(module.requests, "post", post)
    assert (
        _assert_receipt(_call(False, alert_ids="one,two,one", reason="false_positive"), "updated")[
            "updated_alert_count"
        ]
        == 2
    )
    post.assert_called_once_with(
        "https://kibana.example/s/security/api/detection_engine/signals/status",
        headers={"Authorization": "ApiKey secret", "kbn-xsrf": "misp-modules"},
        json={"signal_ids": ["one", "two"], "status": "closed", "reason": "false_positive"},
        timeout=(5, 30),
        allow_redirects=False,
    )
    post.return_value.json = lambda: {"updated": 1, "failures": ["internal detail"]}
    error = _call(False, alert_ids="one,two")["error"]
    assert "before retrying" in error and "internal detail" not in error
    assert "error" in _call(False, alert_ids="*")
    assert "error" in _call(False, status="open", reason="false_positive")
    assert post.call_count == 2
