import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import watcher_domain as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {"operation": "upsert", "collection": "legitimate", "repurchased": "false", "domain": "indicator.example"}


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
    assert result["result_key"] == "watcher_domain"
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


def test_watcher_transfer_writes_destination_before_delete(monkeypatch):
    monkeypatch.setenv("WATCHER_URL", "https://watcher.example")
    monkeypatch.setenv("WATCHER_API_TOKEN", "secret")
    source = {"id": 13, "ticket_id": EVENT, "domain_name": "indicator.example"}
    request = Mock(
        side_effect=[
            Mock(status_code=200, json=lambda: []),
            Mock(status_code=200, json=lambda: [source]),
            Mock(status_code=201),
            Mock(status_code=204),
        ]
    )
    monkeypatch.setattr(module.requests, "request", request)
    _assert_receipt(_call(False, operation="transfer"), "transferred")
    calls = request.call_args_list
    assert [item.args[0] for item in calls] == ["GET", "GET", "POST", "DELETE"]
    assert calls[2].kwargs["json"] == {"domain_name": "indicator.example", "ticket_id": EVENT, "repurchased": False}
    assert calls[3].args[1].endswith("/api/site_monitoring/site/13/")
    assert all(call.kwargs["allow_redirects"] is False for call in calls)
    request.reset_mock(side_effect=True)
    request.side_effect = [
        Mock(status_code=200, json=lambda: []),
        Mock(status_code=200, json=lambda: [source]),
        Mock(status_code=409),
    ]
    assert "409" in _call(False, operation="transfer")["error"]
    assert request.call_count == 3


def test_watcher_rejects_another_tickets_entry_and_cross_origin_pages(monkeypatch):
    monkeypatch.setenv("WATCHER_URL", "https://watcher.example")
    monkeypatch.setenv("WATCHER_API_TOKEN", "secret")
    request = Mock(
        return_value=Mock(
            status_code=200,
            json=lambda: [
                {"id": 5, "ticket_id": "someone else", "domain_name": "indicator.example"},
            ],
        )
    )
    monkeypatch.setattr(module.requests, "request", request)
    assert "different ticket" in _call(False, operation="remove")["error"]
    request.return_value.json = lambda: {
        "results": [],
        "next": "https://another.example/api/common/legitimate_domains/",
    }
    assert "pagination" in _call(False, operation="remove")["error"]
    assert request.call_count == 2
