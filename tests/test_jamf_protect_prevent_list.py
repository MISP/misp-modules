import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import jamf_protect_prevent_list as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
ORIGIN = "https://console.example.org"


def run(operation="block_hash", target=TARGET, **params):
    return module.handler(
        json.dumps(
            {
                "data": [{"Event": {"uuid": EVENT}}],
                "params": {"operation": operation, "sha256": target, **params},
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


LIST_ID = "list-789"
LIST_NAME = f"MISP SHA256 {TARGET}"
MANAGED = {
    "id": LIST_ID,
    "name": LIST_NAME,
    "description": "Managed by MISP Jamf Protect Prevent List",
    "type": "FILEHASH",
    "list": [TARGET],
}


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("JAMF_PROTECT_URL", ORIGIN)
    monkeypatch.setenv("JAMF_PROTECT_CLIENT_ID", "jamf-fixture-client")
    monkeypatch.setenv("JAMF_PROTECT_PASSWORD", "fixture-password")


def _response(body, code=200):
    reply = Mock(status_code=code)
    reply.iter_content.return_value = [json.dumps(body).encode()]
    reply.__enter__ = Mock(return_value=reply)
    reply.__exit__ = Mock(return_value=False)
    return reply


def _page(items, cursor=None):
    return _response({"data": {"listPreventLists": {"items": items, "pageInfo": {"next": cursor}}}})


def _token():
    return _response({"access_token": "fixture-token"})


def test_create_uses_vendor_graphql_and_round_trips_hash(settings):
    with patch.object(
        module.requests, "post", side_effect=[_token(), _page([]), _response({"data": {"createPreventList": MANAGED}})]
    ) as post:
        result = run(target=TARGET.upper(), dry_run=False)
    assert assert_annotation(result, "created")["prevent_list_id"] == LIST_ID
    token, query, mutation = post.call_args_list
    assert token.args == (f"{ORIGIN}/token",)
    assert token.kwargs["json"] == {"client_id": "jamf-fixture-client", "password": "fixture-password"}
    assert query.kwargs["json"]["variables"] == {"next": None}
    assert mutation.kwargs["json"]["variables"] == {
        "name": LIST_NAME,
        "description": MANAGED["description"],
        "values": [TARGET],
    }
    assert mutation.kwargs["headers"] == {"Authorization": "fixture-token"}
    assert all(call.kwargs["allow_redirects"] is False for call in post.call_args_list)
    assert "fixture-" not in json.dumps(result)


def test_paginated_delete_checks_exact_owned_list(settings):
    with patch.object(
        module.requests,
        "post",
        side_effect=[
            _token(),
            _page([], "cursor"),
            _page([MANAGED]),
            _response({"data": {"deletePreventList": {"id": LIST_ID}}}),
        ],
    ) as post:
        assert assert_annotation(run("unblock_hash", dry_run=False), "removed")["prevent_list_id"] == LIST_ID
    assert post.call_args_list[2].kwargs["json"]["variables"] == {"next": "cursor"}
    assert post.call_args.kwargs["json"]["variables"] == {"id": LIST_ID}


@pytest.mark.parametrize(
    ("operation", "items", "status"),
    [
        ("block_hash", [MANAGED], "already_present"),
        ("unblock_hash", [], "already_absent"),
    ],
)
def test_retry_is_read_only_when_state_is_already_correct(settings, operation, items, status):
    with patch.object(module.requests, "post", side_effect=[_token(), _page(items)]) as post:
        assert_annotation(run(operation, dry_run=False), status)
    assert post.call_count == 2


@pytest.mark.parametrize("items", [[dict(MANAGED, description="Another owner")], [MANAGED, MANAGED]])
def test_refuses_to_delete_unmanaged_or_ambiguous_lists(settings, items):
    with patch.object(module.requests, "post", side_effect=[_token(), _page(items)]) as post:
        assert "error" in run("unblock_hash", dry_run=False)
    assert post.call_count == 2


def test_graphql_and_transport_errors_hide_private_details(settings):
    error = _response({"errors": [{"message": "private-graphql-detail"}]})
    with patch.object(module.requests, "post", side_effect=[_token(), error]) as post:
        assert "private-graphql-detail" not in run(dry_run=False)["error"]
        post.side_effect = requests.Timeout("fixture-password")
        assert "fixture-password" not in run(dry_run=False)["error"]
