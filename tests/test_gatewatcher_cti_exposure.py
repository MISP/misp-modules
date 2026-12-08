import json
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

from misp_modules.modules.action_mod import gatewatcher_cti_exposure as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {"domain": "corp.example"}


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
    assert result["result_key"] == "gatewatcher_cti_exposure"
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


def test_gatewatcher_result_drops_account_and_secret_material(monkeypatch):
    monkeypatch.setenv("GATEWATCHER_CTI_DOMAIN", "corp.example")
    monkeypatch.setenv("GATEWATCHER_CTI_API_KEY", "secret")
    response = Mock(
        status_code=200,
        json=lambda: {
            "message": [
                {"Value": "one@corp.example", "password": "private-token"},
                {"Value": "one@CORP.EXAMPLE"},
                {"Value": "unrelated@other.example"},
            ]
        },
    )
    get = Mock(return_value=response)
    monkeypatch.setattr(module.requests, "get", get)
    result = _call(False, minutes="25")
    assert _assert_receipt(result, "summarized")["affected_account_count"] == 1
    assert all(secret not in json.dumps(result) for secret in ("one@", "unrelated@", "private-token", "secret"))
    assert get.call_args.args[0] == "https://api.client.lastinfosec.com/v2/lis/leaked_emails/get_by_domain/corp.example"
    assert get.call_args.kwargs["params"]["api_key"] == "secret"
    assert get.call_args.kwargs["params"]["added_after"]
    assert get.call_args.kwargs["allow_redirects"] is False
    assert "organization domain" in _call(False, domain="other.example")["error"]
    assert "minutes" in _call(False, minutes="10081")["error"]
    assert get.call_count == 1


def test_gatewatcher_annotation_uses_observed_exposure_dates(monkeypatch):
    monkeypatch.setenv("GATEWATCHER_CTI_DOMAIN", "corp.example")
    monkeypatch.setenv("GATEWATCHER_CTI_API_KEY", "secret")
    now = datetime.now(timezone.utc)
    first, last = now - timedelta(minutes=20), now - timedelta(minutes=5)
    response = Mock(
        status_code=200,
        json=lambda: {
            "message": [
                {"Value": "one@corp.example", "ModificationDate": last.isoformat()},
                {"Value": "two@corp.example", "ModificationDate": first.isoformat()},
                {"Value": "one@corp.example", "ModificationDate": "invalid"},
            ]
        },
    )
    monkeypatch.setattr(module.requests, "get", Mock(return_value=response))
    result = _call(False)["data"]
    (obj,) = result["Object"]
    assert datetime.fromisoformat(obj["first_seen"]) == first
    assert datetime.fromisoformat(obj["last_seen"]) == last
