import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import suspicious_verdict as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {"verdict": "SAFE", "investigation_id": "37"}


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
    assert result["result_key"] == "suspicious_verdict"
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


def test_suspicious_verdict_updates_only_the_selected_investigation(monkeypatch):
    monkeypatch.setenv("SUSPICIOUS_URL", "https://suspicious.example")
    monkeypatch.setenv("SUSPICIOUS_API_TOKEN", "secret")
    patch = Mock(return_value=Mock(status_code=200))
    monkeypatch.setattr(module.requests, "patch", patch)
    _assert_receipt(_call(False), "updated")
    patch.assert_called_once_with(
        "https://suspicious.example/api/investigations/37/edit-global/",
        headers={"Authorization": "Token secret", "Accept": "application/json"},
        json={"classification": "SAFE", "score": 10, "confidence": 100},
        timeout=(5, 30),
        allow_redirects=False,
    )
    assert "error" in _call(False, investigation_id="1/2")
    assert "error" in _call(False, verdict="unknown")
    assert patch.call_count == 1
    patch.return_value.status_code = 403
    assert "403" in _call(False)["error"]
