import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import netcraft_takedown as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {"value": "https://phishing.example/login"}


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
    assert result["result_key"] == "netcraft_takedown"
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


def test_netcraft_sends_explicit_target_to_contract_endpoint(monkeypatch):
    endpoint = "https://netcraft.example/contract/report/"
    monkeypatch.setenv("NETCRAFT_TAKEDOWN_URL", endpoint)
    monkeypatch.setenv("NETCRAFT_TAKEDOWN_API_TOKEN", "secret")
    post = Mock(return_value=Mock(status_code=200, text="private vendor reply"))
    monkeypatch.setattr(module.requests, "post", post)
    result = _call(False)
    _assert_receipt(result, "takedown_requested")
    assert "private vendor reply" not in json.dumps(result)
    assert post.call_args.args == (endpoint,)
    assert post.call_args.kwargs["data"]["attack"] == "https://phishing.example/login"
    assert post.call_args.kwargs["headers"]["Authorization"] == "Bearer secret"
    assert post.call_args.kwargs["allow_redirects"] is False
    assert "error" in _call(False, value="https://user:pass@phishing.example")
    assert "error" in _call(False, value="http://127.0.0.1")
    assert post.call_count == 1
    monkeypatch.setenv("NETCRAFT_TAKEDOWN_USERNAME", "account")
    monkeypatch.setenv("NETCRAFT_TAKEDOWN_PASSWORD", "password")
    _assert_receipt(_call(False, value="phishing.example"), "takedown_requested")
    assert post.call_args.kwargs["auth"] == ("account", "password")
    assert "Authorization" not in post.call_args.kwargs["headers"]
