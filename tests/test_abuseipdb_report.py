import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import abuseipdb_report as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {"ip": "8.8.8.8", "categories": "14"}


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
    assert result["result_key"] == "abuseipdb_report"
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


def test_report_uses_only_explicit_reviewed_fields(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "secret")
    post = Mock(
        return_value=Mock(status_code=200, json=lambda: {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 33}})
    )
    monkeypatch.setattr(module.requests, "post", post)
    result = _call(False, categories="18, 14,18", comment="explicit comment")
    assert _assert_receipt(result, "reported")["abuse_confidence_score"] == 33
    assert "explicit comment" not in json.dumps(result)
    post.assert_called_once_with(
        "https://api.abuseipdb.com/api/v2/report",
        headers={"Key": "secret", "Accept": "application/json"},
        data={"ip": "8.8.8.8", "categories": "14,18", "comment": "explicit comment"},
        timeout=(5, 30),
        allow_redirects=False,
    )
    assert "error" in _call(False, ip="127.0.0.1")
    assert "error" in _call(False, categories="14,99")
    assert post.call_count == 1
    post.return_value.status_code = 429
    assert "429" in _call(False)["error"]
