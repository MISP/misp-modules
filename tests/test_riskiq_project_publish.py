import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import riskiq_project_publish as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {"artifact_type": "domain", "value": "indicator.example"}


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
    assert result["result_key"] == "riskiq_project_publish"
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


def test_riskiq_publishes_to_fixed_existing_project(monkeypatch):
    for suffix, value in {
        "URL": "https://riskiq.example",
        "USERNAME": "user",
        "API_KEY": "secret",
        "GUID": "project-1",
    }.items():
        monkeypatch.setenv(f"RISKIQ_PROJECT_{suffix}", value)
    get = Mock(return_value=Mock(status_code=404, headers={"Content-Type": "application/json"}))
    put = Mock(return_value=Mock(status_code=200, json=lambda: {"guid": "artifact-1"}))
    monkeypatch.setattr(module.requests, "get", get)
    monkeypatch.setattr(module.requests, "put", put)
    assert _assert_receipt(_call(False), "published")["artifact_id"] == "artifact-1"
    assert get.call_args.kwargs["params"] == {"project": "project-1", "query": "indicator.example"}
    put.assert_called_once_with(
        "https://riskiq.example/v2/artifact",
        json={"project": "project-1", "query": "indicator.example"},
        auth=("user", "secret"),
        timeout=(5, 30),
        allow_redirects=False,
    )
    get.return_value.status_code = 200
    get.return_value.json = lambda: {"guid": "artifact-1", "query": "indicator.example"}
    _assert_receipt(_call(False), "already_present")
    get.return_value.json = lambda: {"artifacts": [{"guid": "a1"}, {"guid": "a2"}]}
    assert "ambiguous" in _call(False)["error"]
    assert "error" in _call(False, artifact_type="url", value="http://u:p@indicator.example")
    get.return_value.status_code = 404
    get.return_value.headers = {"Content-Type": "text/html"}
    assert "404" in _call(False)["error"]
    assert put.call_count == 1
