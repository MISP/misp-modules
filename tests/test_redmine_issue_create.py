import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import redmine_issue_create

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
EVENT = {"info": "Example event", "uuid": UUID, "Attribute": [{"value": "private data"}]}


def query(**params):
    return json.dumps({"data": {"Event": EVENT}, "params": {"project_id": "5", **params}})


@pytest.fixture()
def connection(monkeypatch):
    monkeypatch.setenv("REDMINE_URL", "https://example.org/redmine/")
    monkeypatch.setenv("REDMINE_API_KEY", "sample-key")


def test_default_dry_run_uses_metadata_and_requires_no_network():
    with patch.object(redmine_issue_create.requests, "post") as post:
        result = redmine_issue_create.handler(query(tracker_id="7"))
    post.assert_not_called()
    assert result["data"] == {
        "dry_run": True,
        "event_uuid": UUID,
        "payload": {
            "issue": {
                "project_id": 5,
                "tracker_id": 7,
                "subject": f"MISP event {UUID} Example event",
                "description": f"MISP event UUID: {UUID}",
            }
        },
    }


def test_acknowledged_create_returns_an_issue_link(connection):
    reply = Mock(status_code=201)
    reply.json.return_value = {"issue": {"id": 88}}
    with patch.object(redmine_issue_create.requests, "post", return_value=reply) as post:
        result = redmine_issue_create.handler(query(dry_run="false", url="https://other.example"))
    post.assert_called_once_with(
        "https://example.org/redmine/issues.json",
        json={
            "issue": {
                "project_id": 5,
                "subject": f"MISP event {UUID} Example event",
                "description": f"MISP event UUID: {UUID}",
            }
        },
        headers={"X-Redmine-API-Key": "sample-key", "Accept": "application/json"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    assert result["data"]["issue_url"] == "https://example.org/redmine/issues/88"


@pytest.mark.parametrize("options", [{"project_id": True}, {"tracker_id": "abc"}, {"dry_run": "invalid"}])
def test_invalid_workflow_parameters_stop_before_network_call(options):
    with patch.object(redmine_issue_create.requests, "post") as post:
        assert "error" in redmine_issue_create.handler(query(**options))
    post.assert_not_called()


def test_http_errors_and_uncertain_delivery_do_not_leak_secrets(connection):
    reply = Mock(status_code=422, text="sample-key")
    with patch.object(redmine_issue_create.requests, "post", return_value=reply):
        assert redmine_issue_create.handler(query(dry_run="false")) == {
            "error": "Redmine returned HTTP 422 while creating an issue."
        }
    with patch.object(redmine_issue_create.requests, "post", side_effect=requests.Timeout("sample-key")):
        assert "Check the project before retrying" in redmine_issue_create.handler(query(dry_run="false"))["error"]
