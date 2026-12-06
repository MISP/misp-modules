import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import telegram

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TOKEN = "123456:example-token"
EVENT = {"info": "Example event", "uuid": UUID, "date": "2026-03-04", "Attribute": [{"value": "private data"}]}


@pytest.fixture(autouse=True)
def config(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "-100123456789")


def query(params=None, data=None):
    return json.dumps({"data": {"Event": EVENT} if data is None else data, "params": params or {}})


def run(payload, status=200, **kwargs):
    reply = Mock(status_code=status)
    reply.json.return_value = payload
    with patch.object(telegram.requests, "post", return_value=reply) as post:
        result = telegram.handler(query(**kwargs))
    return result, post


def test_sends_plain_text_to_server_configured_chat():
    result, post = run({"ok": True, "result": {"message_id": 1}}, params={"chat_id": "10", "bot_token": "wrong"})
    assert result == {"data": True}
    post.assert_called_once_with(
        f"https://api.telegram.org/bot{TOKEN}/sendMessage",
        json={
            "chat_id": -100123456789,
            "text": f"MISP event: Example event\nEvent UUID: {UUID}",
            "link_preview_options": {"is_disabled": True},
        },
        timeout=(5, 15),
        allow_redirects=False,
    )


def test_template_cannot_see_event_attributes():
    result, post = run(
        {"ok": True, "result": {"message_id": 0}}, params={"message_template": "{{ Event.date }} {{ Event.Attribute }}"}
    )
    assert result == {"data": True}
    assert post.call_args.kwargs["json"]["text"] == "2026-03-04"


@pytest.mark.parametrize("template", ["x" * 4097, "{{", {}])
def test_invalid_templates_do_not_post(template):
    result, post = run({}, params={"message_template": template})
    assert result["data"] is False
    post.assert_not_called()


@pytest.mark.parametrize("payload", [{"ok": False}, {"ok": True}, {"ok": True, "result": {"message_id": True}}])
def test_delivery_requires_acknowledgement(payload):
    assert run(payload)[0]["data"] is False


def test_network_and_http_errors_omit_credentials():
    assert run({"description": TOKEN}, status=401)[0]["error"] == "Telegram Bot API returned HTTP 401."
    with patch.object(telegram.requests, "post", side_effect=requests.Timeout(TOKEN)):
        assert telegram.handler(query())["error"] == "Telegram request failed or returned invalid JSON."
