import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import arabybot

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
KEY = "abk_example"
NUMBER = "+1 202-555-0199"
EVENT = {"info": "Example event", "uuid": UUID, "date": "2026-03-04", "Attribute": [{"value": "private data"}]}
ACCEPTED = {"success": True, "id": 513, "status": "accepted"}


@pytest.fixture(autouse=True)
def config(monkeypatch):
    monkeypatch.setenv("ARABYBOT_SEND_KEY", KEY)


def query(data=None, **params):
    return json.dumps({"data": {"Event": EVENT} if data is None else data, "params": {"recipients": NUMBER, **params}})


def run(*replies, **kwargs):
    mocks = []
    for status, payload in replies or [(200, ACCEPTED)]:
        mocks.append(Mock(status_code=status))
        mocks[-1].json.return_value = payload
    with patch.object(arabybot.requests, "post", side_effect=mocks) as post:
        result = arabybot.handler(query(**kwargs))
    return result, post


def test_sends_plain_text():
    result, post = run()
    assert result == {"data": True}
    post.assert_called_once_with(
        "https://app.arabybot.com/api/v1/messages/text",
        json={"to": "12025550199", "text": f"MISP event: Example event\nEvent UUID: {UUID}"},
        headers={"Authorization": f"Bearer {KEY}"},
        timeout=(5, 25),
        allow_redirects=False,
    )


def test_sends_whatsapp_template_with_one_line():
    result, post = run(whatsapp_template="misp_event", whatsapp_template_language="ar", sender_number="+12025550123")
    assert result == {"data": True}
    assert post.call_args.args == ("https://app.arabybot.com/api/v1/messages/template",)
    assert post.call_args.kwargs["json"] == {
        "to": "12025550199",
        "from": "12025550123",
        "template": "misp_event",
        "language": "ar",
        "variables": [f"MISP event: Example event; Event UUID: {UUID}"],
    }


def test_whatsapp_template_language_defaults_to_english():
    assert run(whatsapp_template="misp_event")[1].call_args.kwargs["json"]["language"] == "en"


def test_template_variable_has_no_tabs_or_runs_of_spaces():
    post = run(whatsapp_template="misp_event", message_template="a \t  b\r\n\n  {{ Event.date }} ")[1]
    assert post.call_args.kwargs["json"]["variables"] == ["a b; 2026-03-04"]


def test_message_template_cannot_see_event_attributes():
    result, post = run(message_template="{{ Event.date }} {{ Event.Attribute }}")
    assert result == {"data": True}
    assert post.call_args.kwargs["json"]["text"] == "2026-03-04"


@pytest.mark.parametrize("params, limit", [({}, 4096), ({"whatsapp_template": "misp_event"}, 800)])
def test_long_messages_are_cropped(params, limit):
    for length in (limit, limit + 1):
        body = run(message_template="x" * length, **params)[1].call_args.kwargs["json"]
        text = body["variables"][0] if params else body["text"]
        assert text == ("x" * limit if length == limit else "x" * (limit - 1) + "…")


def test_each_number_gets_the_message_once():
    result, post = run((200, ACCEPTED), (200, ACCEPTED), recipients="+12025550199, 12025550123,+12025550199,")
    assert result == {"data": True}
    assert [call.kwargs["json"]["to"] for call in post.call_args_list] == ["12025550199", "12025550123"]


def test_one_refused_number_does_not_stop_the_next():
    refused = (422, {"success": False, "error_code": "BAD_PHONE", "message_en": NUMBER})
    result, post = run(refused, (200, ACCEPTED), recipients="+12025550199,+12025550123")
    assert post.call_count == 2
    assert result == {"data": False, "error": "ArabyBot did not send to 1 of 2 numbers: HTTP 422 BAD_PHONE."}


@pytest.mark.parametrize(
    "params",
    [
        {"recipients": ""},
        {"recipients": "0123456789"},
        {"recipients": "sales@example.com"},
        {"recipients": 12025550199},
        {"sender_number": "main"},
        {"message_template": "{{"},
        {"message_template": "{{ Event.nothing }}"},
        {"message_template": {"a": 1}},
        {"data": {}},
        {"data": []},
    ],
)
def test_invalid_requests_do_not_post(params):
    result, post = run(**params)
    assert result["data"] is False and result["error"]
    post.assert_not_called()


@pytest.mark.parametrize("key", ["", "wrong", "abk_a b"])
def test_missing_or_malformed_key_does_not_post(monkeypatch, key):
    monkeypatch.setenv("ARABYBOT_SEND_KEY", key)
    result, post = run()
    assert result == {"data": False, "error": "Set ARABYBOT_SEND_KEY on the module server."}
    post.assert_not_called()


@pytest.mark.parametrize(
    "status, payload, reason",
    [
        (200, {"success": False}, "HTTP 200"),
        (200, ["success"], "HTTP 200"),
        (202, {"success": False, "error_code": "UNCERTAIN"}, "WhatsApp did not confirm the message"),
        (302, {}, "HTTP 302"),
        (401, {"error_code": "INVALID_KEY", "message_en": KEY}, "HTTP 401 INVALID_KEY"),
        (500, {"error_code": f"leak {KEY}"}, "HTTP 500."),
    ],
)
def test_success_needs_an_accepted_message(status, payload, reason):
    result, _ = run((status, payload))
    assert result["data"] is False
    assert reason in result["error"]
    assert KEY not in result["error"]


@pytest.mark.parametrize("error", [requests.Timeout(KEY), requests.ConnectionError(NUMBER)])
def test_network_errors_omit_credentials_and_numbers(error):
    with patch.object(arabybot.requests, "post", side_effect=error):
        assert (
            arabybot.handler(query())["error"]
            == "ArabyBot did not send to 1 of 1 numbers: the request failed or returned invalid JSON."
        )
