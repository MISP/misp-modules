import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.action_mod import request_tracker_ticket as rt

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
BASE = "https://rt.example.org/helpdesk"


def query(**params):
    return json.dumps(
        {
            "data": {"Event": {"uuid": UUID, "info": "Example incident", "first_seen": "2023-11-14T22:13:20Z"}},
            "params": {"queue_id": "4", **params},
        }
    )


def configure(monkeypatch):
    monkeypatch.setenv("REQUEST_TRACKER_URL", BASE)
    monkeypatch.setenv("REQUEST_TRACKER_TOKEN", "test-token")


def reply(status, data):
    return Mock(status_code=status, json=Mock(return_value=data))


def test_default_preview_has_no_network_or_credentials():
    with patch.object(rt.requests, "get") as get, patch.object(rt.requests, "post") as post:
        result = rt.handler(query())
    assert result["data"]["dry_run"]
    assert result["data"]["payload"]["Queue"] == 4
    get.assert_not_called()
    post.assert_not_called()


def test_live_creates_ticket_once_and_returns_annotated_reference(monkeypatch):
    configure(monkeypatch)
    with (
        patch.object(rt.requests, "get", return_value=reply(200, {"items": []})) as get,
        patch.object(rt.requests, "post", return_value=reply(201, {"type": "ticket", "id": "16"})) as post,
    ):
        result = rt.handler(query(dry_run=False))["data"]
    assert result["created"] and result["ticket_url"] == f"{BASE}/Ticket/Display.html?id=16"
    get.assert_called_once_with(
        f"{BASE}/REST/2.0/tickets",
        params={"query": f"Queue = 4 AND Subject = 'MISP event {UUID}'", "per_page": 2},
        headers={"Accept": "application/json", "Authorization": "token test-token"},
        timeout=(5, 20),
        allow_redirects=False,
    )
    payload = post.call_args.kwargs["json"]
    assert "Example incident" in payload["Content"] and "attributes" not in payload
    assert post.call_args.args[0] == f"{BASE}/REST/2.0/ticket"
    obj = result["Object"][0]
    assert obj["name"] == "annotation" and obj["first_seen"] == "2023-11-14T22:13:20+00:00"


def test_reuses_visible_ticket_on_repeat(monkeypatch):
    configure(monkeypatch)
    with (
        patch.object(rt.requests, "get", return_value=reply(200, {"items": [{"type": "ticket", "id": "9"}]})),
        patch.object(rt.requests, "post") as post,
    ):
        result = rt.handler(query(dry_run="false"))["data"]
    assert not result["created"] and result["ticket_id"] == 9
    post.assert_not_called()


def test_failed_search_never_creates_ticket(monkeypatch):
    configure(monkeypatch)
    with patch.object(rt.requests, "get") as get, patch.object(rt.requests, "post") as post:
        get.return_value = reply(403, {})
        assert "HTTP 403" in rt.handler(query(dry_run=False))["error"]
        get.return_value = reply(200, {"items": [{}, {}]})
        assert "More than one" in rt.handler(query(dry_run=False))["error"]
        get.side_effect = requests.Timeout("test-token")
        assert "test-token" not in rt.handler(query(dry_run=False))["error"]
    post.assert_not_called()


def test_invalid_queue_or_endpoint_never_contacts_tracker(monkeypatch):
    configure(monkeypatch)
    with patch.object(rt.requests, "get") as get:
        assert "numeric" in rt.handler(query(queue_id="1 OR 1 = 1", dry_run=False))["error"]
        monkeypatch.setenv("REQUEST_TRACKER_URL", "http://rt.example.org")
        assert "HTTPS" in rt.handler(query(dry_run=False))["error"]
    get.assert_not_called()
