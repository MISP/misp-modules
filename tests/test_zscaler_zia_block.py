import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import zscaler_zia_block as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "example.org"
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


API = "https://api.zsapi.net/zia/api/v1"


@pytest.fixture
def settings(monkeypatch):
    for key, value in {
        "VANITY_DOMAIN": "example",
        "CLIENT_ID": "fixture-id",
        "CLIENT_SECRET": "fixture-secret",
        "BLOCK_CATEGORY_ID": "CUSTOM_01",
    }.items():
        monkeypatch.setenv(f"ZSCALER_ZIA_{key}", value)


def _response(body, code=200):
    return Mock(status_code=code, content=b"{}", json=Mock(return_value=body))


def _login():
    return _response({"access_token": "fixture-token"})


@pytest.mark.parametrize(
    ("operation", "kind", "values", "action"),
    [
        ("block", "blacklistUrls", [], "ADD_TO_LIST"),
        ("unblock", "blacklistUrls", ["example.org"], "REMOVE_FROM_LIST"),
        ("add_to_category", "urls", [], "ADD_TO_LIST"),
        ("remove_from_category", "urls", ["example.org"], "REMOVE_FROM_LIST"),
    ],
)
def test_sends_only_an_incremental_staged_change(settings, operation, kind, values, action):
    body = {kind: values}
    if kind == "urls":
        body.update(id="CUSTOM_01", configuredName="MISP blocks")
    with patch.object(
        module.requests, "request", side_effect=[_login(), _response(body), _response({}, 204)]
    ) as request:
        assert_annotation(run(operation, dry_run=False), "staged_for_activation")
    method, path = (
        ("PUT", "/urlCategories/CUSTOM_01") if kind == "urls" else ("POST", "/security/advanced/blacklistUrls")
    )
    assert request.call_args.args == (method, API + path)
    assert request.call_args.kwargs["params"] == {"action": action}
    assert request.call_args.kwargs["json"] == (
        {kind: [TARGET], "configuredName": "MISP blocks"} if kind == "urls" else {kind: [TARGET]}
    )
    assert request.call_args_list[0].args[1] == "https://example.zslogin.net/oauth2/v1/token"
    assert request.call_count == 3


def test_wildcard_scope_is_explicit_and_never_promoted_to_a_parent():
    assert run(include_subdomains=True)["data"]["target"] == ".example.org"
    for value in ("www.example.org", "co.uk", "blogspot.com", "https://example.org/a"):
        assert "error" in run(target=value, include_subdomains=True)
    assert run(target="https://Example.org/Case?token=value")["data"]["target"] == "example.org/Case?token=value"


def test_idempotent_and_rejects_bad_list_responses(settings):
    with patch.object(
        module.requests, "request", side_effect=[_login(), _response({"blacklistUrls": [TARGET]})]
    ) as request:
        assert_annotation(run(dry_run=False), "already_present")
    assert request.call_count == 2
    with patch.object(module.requests, "request", side_effect=[_login(), _response({"blacklistUrls": None})]):
        assert "list entries" in run(dry_run=False)["error"]
    with patch.object(module.requests, "request", side_effect=requests.Timeout("fixture-secret")):
        assert "fixture-secret" not in run(dry_run=False)["error"]
