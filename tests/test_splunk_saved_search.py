import json
from unittest.mock import patch

from misp_modules.modules.expansion import splunk_saved_search as splunk

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(kind="hostname", value="Example.Org.", **config):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": config})


def configure(monkeypatch):
    monkeypatch.setenv("MISP_SPLUNK_ES_URL", "https://splunk.example.org:8089")
    monkeypatch.setenv("MISP_SPLUNK_ES_TOKEN", "test-token")
    monkeypatch.setenv("MISP_SPLUNK_SEARCH_NAME", "Completed IOC summary")


def test_uses_latest_completed_job_and_dates_only_exact_rows(monkeypatch):
    configure(monkeypatch)
    history = {
        "entry": [
            {"name": "running", "published": "2026-03-05T05:30:00Z", "content": {"isDone": False}},
            {"name": "older", "published": "2026-03-01T04:30:00Z", "content": {"isDone": True}},
            {
                "name": "recent",
                "published": "2026-03-04T05:30:00Z",
                "content": {"isDone": True},
                "links": {"self": "https://example.net/disallowed"},
            },
        ]
    }
    data = {
        "results": [
            {"observable": "example.org.unrelated.example", "_time": "2026-03-06T00:00:00Z"},
            {"observable": "example.org", "first_seen": 1700000000, "last_seen": 1700000020, "_raw": "excluded"},
            {"observable": "EXAMPLE.ORG.", "_time": "2026-03-03T05:30:00Z"},
        ]
    }
    with patch.object(splunk, "_get", side_effect=[history, data]) as get:
        results = splunk.handler(query())["results"]
    assert get.call_args_list[0].args[0].endswith("/saved/searches/Completed%20IOC%20summary/history")
    assert get.call_args_list[1].args[0].endswith("/search/v2/jobs/recent/results")
    assert get.call_args_list[1].args[-1] == {"count": 250}
    rows = results["Object"]
    assert len(rows) == 2 and rows[0]["ObjectReference"][0]["referenced_uuid"] == UUID
    assert rows[0]["first_seen"] == "2023-11-14T22:13:20+00:00"
    assert rows[0]["last_seen"] == "2023-11-14T22:13:40+00:00"
    assert rows[1]["first_seen"] == rows[1]["last_seen"] == "2026-03-03T05:30:00+00:00"
    assert "excluded" not in json.dumps(rows)


def test_refuses_incomplete_jobs_and_preview_results(monkeypatch):
    configure(monkeypatch)
    with patch.object(splunk, "_get", return_value={"entry": []}) as get:
        assert "No completed" in splunk.handler(query())["error"]
        get.assert_called_once()
    history = {"entry": [{"name": "sid", "content": {"isDone": True}}]}
    with patch.object(splunk, "_get", side_effect=[history, {"preview": True, "results": []}]):
        assert "preview-only" in splunk.handler(query())["error"]


def test_bad_positive_scope_never_queries_splunk(monkeypatch):
    configure(monkeypatch)
    with patch.object(splunk, "_get") as get:
        assert "valid DNS name" in splunk.handler(query(value="example.org/../../services"))["error"]
        assert "max_rows" in splunk.handler(query(max_rows=1001))["error"]
        monkeypatch.setenv("MISP_SPLUNK_SEARCH_NAME", "../other")
        assert "saved search name" in splunk.handler(query())["error"]
    get.assert_not_called()
