import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.action_mod import splunk_es_notable_status as splunk

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
FIRST = f"{UUID}@@notable@@{'a' * 32}"
SECOND = f"{UUID}@@notable@@{'b' * 32}"
BASE = "https://splunk.example.org:8089"


def query(**options):
    return json.dumps(
        {
            "data": {"Event": {"uuid": UUID}},
            "params": {"rule_uids": FIRST, "status_id": "5", **options},
        }
    )


def configure(monkeypatch):
    monkeypatch.setenv("MISP_SPLUNK_ES_URL", BASE)
    monkeypatch.setenv("MISP_SPLUNK_ES_TOKEN", "test-token")


def reply(status, body):
    return Mock(status_code=status, json=Mock(return_value=body))


def test_preview_deduplicates_without_credentials_or_requests():
    with patch.object(splunk.requests, "post") as post:
        result = splunk.handler(query(rule_uids=f"{FIRST},{FIRST.upper().replace('NOTABLE', 'notable')},{SECOND}"))[
            "data"
        ]
    assert result["dry_run"] and result["rule_uids"] == [FIRST, SECOND]
    assert result["change"]["status"] == "5" and UUID in result["change"]["comment"]
    post.assert_not_called()


def test_live_updates_each_notable_and_retains_partial_failures(monkeypatch):
    configure(monkeypatch)
    with patch.object(
        splunk.requests,
        "post",
        side_effect=[reply(200, {"success": True, "success_count": 1, "failure_count": 0}), reply(404, {})],
    ) as post:
        result = splunk.handler(query(rule_uids=f"{FIRST},{SECOND}", dry_run=False, new_owner="analyst"))["data"]
    assert result["updated"] == [FIRST] and result["failed"] == [
        {"rule_uid": SECOND, "error": "Splunk returned HTTP 404."}
    ]
    assert [obj["name"] for obj in result["Object"]] == ["annotation"]
    assert "first_seen" not in result["Object"][0]
    assert post.call_count == 2
    for call, uid in zip(post.call_args_list, (FIRST, SECOND)):
        assert call.args == (f"{BASE}/services/notable_update",)
        assert call.kwargs["headers"]["Authorization"] == "Bearer test-token"
        assert not call.kwargs["allow_redirects"]
        assert call.kwargs["data"]["ruleUIDs"] == uid
        assert call.kwargs["data"]["newOwner"] == "analyst"


def test_rejects_bad_ids_before_contact_and_rejects_unconfirmed_success(monkeypatch):
    configure(monkeypatch)
    with patch.object(splunk.requests, "post") as post:
        assert "UUID@@notable@@hash" in splunk.handler(query(rule_uids=f"{FIRST},*", dry_run=False))["error"]
        post.assert_not_called()
        post.return_value = reply(200, {"success": True, "success_count": 0, "failure_count": 0})
        result = splunk.handler(query(dry_run=False))["data"]
        assert result["updated"] == [] and "did not confirm" in result["failed"][0]["error"]


def test_endpoint_errors_are_reported_without_echoing_credentials(monkeypatch):
    configure(monkeypatch)
    with patch.object(splunk.requests, "post") as post:
        monkeypatch.setenv("MISP_SPLUNK_ES_URL", "http://splunk.example.org")
        assert "HTTPS" in splunk.handler(query(dry_run=False))["error"]
        post.assert_not_called()
        monkeypatch.setenv("MISP_SPLUNK_ES_URL", BASE)
        post.side_effect = requests.Timeout("test-token")
        result = splunk.handler(query(dry_run=False))["data"]
        assert "test-token" not in result["failed"][0]["error"]
