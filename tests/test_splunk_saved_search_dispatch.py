import json
from unittest.mock import Mock, patch

import pytest

from misp_modules.modules.expansion import splunk_saved_search as archive
from misp_modules.modules.expansion import splunk_saved_search_dispatch as splunk

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(**config):
    return json.dumps({"attribute": {"type": "hostname", "value": "Example.Org.", "uuid": UUID}, "config": config})


def configure(monkeypatch):
    monkeypatch.setenv("MISP_SPLUNK_ES_URL", "https://splunk.example.org:8089")
    monkeypatch.setenv("MISP_SPLUNK_ES_TOKEN", "test-token")
    monkeypatch.setenv("MISP_SPLUNK_SEARCH_NAME", "Completed IOC summary")


def test_dispatch_runs_only_configured_search_as_user_and_filters_completed_results(monkeypatch):
    configure(monkeypatch)
    monkeypatch.setenv("MISP_SPLUNK_SEARCH_ALLOW_DISPATCH", "1")
    reply = Mock(status_code=201, json=Mock(return_value={"sid": "launch_id.123"}))
    status = {"entry": [{"name": "launch_id.123", "content": {"dispatchState": "DONE", "isDone": True}}]}
    rows = {
        "results": [
            {"observable": "example.net", "_time": "2026-03-05T05:30:00Z"},
            {"observable": "example.org", "first_seen": 1700000000, "last_seen": 1700000020},
        ]
    }
    with (
        patch.object(splunk.requests, "post", return_value=reply) as post,
        patch.object(splunk, "_get", return_value=status) as get,
        patch.object(archive, "_get", return_value=rows) as results_get,
    ):
        result = splunk.handler(query(lookback_hours=8))["results"]
    post.assert_called_once_with(
        "https://splunk.example.org:8089/servicesNS/nobody/search/saved/searches/Completed%20IOC%20summary/dispatch",
        headers={"Accept": "application/json", "Authorization": "Bearer test-token"},
        auth=None,
        params={"output_mode": "json"},
        data={
            "dispatchAs": "user",
            "force_dispatch": "0",
            "trigger_actions": "0",
            "dispatch.earliest_time": "-8h",
            "dispatch.latest_time": "now",
            "dispatch.max_time": str(splunk.DISPATCH_TIMEOUT),
        },
        timeout=(5, 15),
        allow_redirects=False,
    )
    assert get.call_args_list[0].args[0].endswith("/search/jobs/launch_id.123")
    assert results_get.call_args.args[0].endswith("/search/v2/jobs/launch_id.123/results")
    (obj,) = result["Object"]
    assert obj["first_seen"] == "2023-11-14T22:13:20+00:00"
    assert obj["last_seen"] == "2023-11-14T22:13:40+00:00"
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID


def test_dispatch_requires_server_opt_in(monkeypatch):
    configure(monkeypatch)
    monkeypatch.delenv("MISP_SPLUNK_SEARCH_ALLOW_DISPATCH", raising=False)
    with patch.object(splunk.requests, "post") as post:
        assert "MISP_SPLUNK_SEARCH_ALLOW_DISPATCH" in splunk.handler(query())["error"]
    post.assert_not_called()


def test_dispatch_timeout_fails_without_reading_preview_or_redispatching(monkeypatch):
    configure(monkeypatch)
    monkeypatch.setenv("MISP_SPLUNK_SEARCH_ALLOW_DISPATCH", "1")
    status = {"entry": [{"name": "launch_id.123", "content": {"dispatchState": "RUNNING"}}]}
    with (
        patch.object(splunk, "_dispatch", return_value="launch_id.123") as dispatch,
        patch.object(splunk, "_get", return_value=status) as get,
        patch.object(splunk.time, "monotonic", side_effect=[0, 0, splunk.DISPATCH_TIMEOUT, splunk.DISPATCH_TIMEOUT]),
        patch.object(splunk.time, "sleep"),
    ):
        assert "launch_id.123 did not finish" in splunk.handler(query())["error"]
    dispatch.assert_called_once()
    get.assert_called_once()


def test_dispatch_rejects_mismatched_metadata(monkeypatch):
    configure(monkeypatch)
    monkeypatch.setenv("MISP_SPLUNK_SEARCH_ALLOW_DISPATCH", "1")
    with (
        patch.object(splunk, "_dispatch", return_value="launch_id.123"),
        patch.object(
            splunk, "_get", return_value={"entry": [{"name": "other", "content": {"dispatchState": "DONE"}}]}
        ) as get,
    ):
        assert "did not identify the dispatched job" in splunk.handler(query())["error"]
    get.assert_called_once()


@pytest.mark.parametrize("finalized", [True, "1", "true"])
def test_dispatch_rejects_finalized_jobs_that_report_done(monkeypatch, finalized):
    configure(monkeypatch)
    monkeypatch.setenv("MISP_SPLUNK_SEARCH_ALLOW_DISPATCH", "1")
    status = {
        "entry": [
            {
                "name": "launch_id.123",
                "content": {"dispatchState": "DONE", "isDone": True, "isFinalized": finalized},
            }
        ]
    }
    with (
        patch.object(splunk, "_dispatch", return_value="launch_id.123"),
        patch.object(splunk, "_get", return_value=status),
        patch.object(archive, "_get") as results_get,
    ):
        result = splunk.handler(query())
    assert result == {"error": "Splunk job launch_id.123 was finalized before completion."}
    results_get.assert_not_called()
