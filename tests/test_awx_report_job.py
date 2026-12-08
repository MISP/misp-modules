import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import awx_report_job as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {}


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
    assert result["result_key"] == "awx_report_job"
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


def test_awx_queues_reporting_job(monkeypatch):
    monkeypatch.setenv("AWX_URL", "https://awx.example")
    monkeypatch.setenv("AWX_API_TOKEN", "secret")
    monkeypatch.setenv("AWX_REPORT_TEMPLATE_ID", "34")
    post = Mock(return_value=Mock(status_code=201, json=lambda: {"job": 43, "ignored_fields": {}}))
    monkeypatch.setattr(module.requests, "post", post)
    assert _assert_receipt(_call(False), "queued")["job_id"] == 43
    post.assert_called_once_with(
        "https://awx.example/api/v2/job_templates/34/launch/",
        headers={"Authorization": "Bearer secret"},
        json={"extra_vars": {"misp_event_uuid": EVENT}},
        timeout=(5, 30),
        allow_redirects=False,
    )
    post.return_value.json = lambda: {"job": 45, "ignored_fields": {"extra_vars": "{}"}}
    assert "variables" in _call(False)["error"]
    monkeypatch.setenv("AWX_URL", "https://awx.example/unsafe")
    assert "origin" in _call(False)["error"]
