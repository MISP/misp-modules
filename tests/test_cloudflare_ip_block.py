import json
from unittest.mock import Mock, patch

import pytest

from misp_modules.modules.action_mod import cloudflare_ip_block as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "192.0.2.45"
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


ACCOUNT = "a" * 32
RULE_ID = "b" * 32


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_IP_BLOCK_ACCOUNT_ID", ACCOUNT)
    monkeypatch.setenv("CLOUDFLARE_IP_BLOCK_API_TOKEN", "fixture-token")


def _response(result, success=True):
    return Mock(status_code=200, json=Mock(return_value={"success": success, "result": result}))


def _rule(value=TARGET, kind="ip", owned=True):
    return {
        "id": RULE_ID,
        "mode": "block",
        "configuration": {"target": kind, "value": value},
        "notes": "MISP Cloudflare IP Block" if owned else "another owner",
    }


@pytest.mark.parametrize(("ip", "kind"), [(TARGET, "ip"), ("2001:db8::1", "ip6")])
def test_creates_account_level_block(settings, ip, kind):
    rule = _rule(ip, kind)
    with patch.object(module.requests, "request", side_effect=[_response([]), _response(rule)]) as request:
        assert assert_annotation(run(target=ip, dry_run=False), "blocked")["rule_id"] == RULE_ID
    assert request.call_args.args == (
        "POST",
        f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/firewall/access_rules/rules",
    )
    assert request.call_args.kwargs["json"] == {key: rule[key] for key in ("mode", "configuration", "notes")}
    assert request.call_args_list[0].kwargs["params"]["configuration.target"] == kind


def test_release_targets_only_the_managed_rule(settings):
    with patch.object(
        module.requests, "request", side_effect=[_response([_rule()]), _response({"id": RULE_ID})]
    ) as request:
        assert_annotation(run("unblock", dry_run=False), "removed")
    assert request.call_args.args[0] == "DELETE" and request.call_args.args[1].endswith(RULE_ID)
    with patch.object(module.requests, "request", side_effect=[_response([_rule(owned=False)])]) as request:
        assert "outside this module" in run("unblock", dry_run=False)["error"]
    request.assert_called_once()


def test_retry_and_false_success_are_handled(settings):
    with patch.object(module.requests, "request", return_value=_response([_rule()])) as request:
        assert_annotation(run(dry_run=False), "already_present")
        request.assert_called_once()
        request.return_value = _response([], success=False)
        assert "did not acknowledge" in run(dry_run=False)["error"]
