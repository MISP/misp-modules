import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import minemeld_indicator_publish as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "192.0.2.45"
ORIGIN = "https://console.example.org"


def run(operation="ip", target=TARGET, **params):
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


@pytest.fixture
def settings(monkeypatch):
    for key, value in {
        "URL": ORIGIN,
        "LOCALDB_NODE": "misp-local",
        "USERNAME": "fixture-user",
        "PASSWORD": "fixture-pass",
    }.items():
        monkeypatch.setenv(f"MINEMELD_{key}", value)


@pytest.mark.parametrize(
    ("kind", "value", "normalized", "remote_type"),
    [
        ("ip", "192.0.2.45", "192.0.2.45", "IPv4"),
        ("ip", "2001:0db8::1", "2001:db8::1", "IPv6"),
        ("domain", "Example.ORG.", "example.org", "domain"),
        ("url", "https://example.org/path", "https://example.org/path", "URL"),
    ],
)
def test_appends_one_typed_indicator_to_the_configured_node(settings, kind, value, normalized, remote_type):
    with patch.object(
        module.requests, "post", return_value=Mock(status_code=200, json=Mock(return_value={"result": "ok"}))
    ) as post:
        result = run(kind, value, dry_run=False)
    assert assert_annotation(result, "published")["target"] == normalized
    post.assert_called_once_with(
        f"{ORIGIN}/config/data/misp-local_indicators/append",
        auth=("fixture-user", "fixture-pass"),
        headers={"Accept": "application/json"},
        params={"h": "misp-local", "t": "localdb"},
        json={
            "indicator": normalized,
            "type": remote_type,
            "comment": f"MISP event {EVENT}",
            "share_level": "red",
            "confidence": 100,
            "ttl": 86400,
        },
        timeout=(4, 12),
        allow_redirects=False,
    )


def test_http_and_application_errors_never_report_success(settings):
    reply = Mock(status_code=400, json=Mock(return_value={"error": {"message": "fixture-pass"}}))
    with patch.object(module.requests, "post", return_value=reply) as post:
        assert "HTTP 400" in run(dry_run=False)["error"]
        reply.status_code = 200
        assert "acknowledge" in run(dry_run=False)["error"]
        post.side_effect = requests.Timeout("fixture-pass")
        assert "fixture-pass" not in run(dry_run=False)["error"]
