"""Send a MISP workflow notification through the Telegram Bot API."""

import json
import os
import re

import requests
from jinja2 import TemplateError

from ._utils import utils

API_URL = "https://api.telegram.org"
DEFAULT_TEMPLATE = "MISP event: {{ Event.info }}\nEvent UUID: {{ Event.uuid }}"
returns = "boolean"
moduleconfig = {
    "params": {
        "message_template": {
            "type": "large_string",
            "description": "Plain-text Jinja2 message using the event info, UUID, date and ID",
            "value": DEFAULT_TEMPLATE,
            "jinja_supported": True,
        },
    },
    "blocking": False,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Telegram Notification",
    "description": "Send a plain-text event notification to a configured Telegram chat.",
    "module-type": ["action"],
    "logo": "",
    "requirements": ["requests", "A Telegram bot with permission to post in the configured chat"],
    "features": (
        "Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID on the module server. The action renders an optional Jinja2 "
        "message from selected event metadata, posts it once and checks the Telegram message acknowledgement."
    ),
    "references": ["https://core.telegram.org/bots/api#sendmessage"],
    "input": "One MISP event in workflow data.",
    "output": "Boolean success from the Telegram send acknowledgement.",
}


class TelegramError(ValueError):
    pass


def _message(data, template):
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    event = data.get("Event", data) if isinstance(data, dict) else None
    if not isinstance(event, dict) or not any(event.get(k) for k in ("uuid", "info")):
        raise TelegramError("A MISP event in workflow data is required.")
    selected = {k: event[k] for k in ("info", "uuid", "date", "id") if type(event.get(k)) in (str, int)}
    if not isinstance(template, str):
        raise TelegramError("The Telegram message template must be a string.")
    message = utils.renderTemplate({"Event": selected}, template or DEFAULT_TEMPLATE).strip()
    if not 1 <= len(message) <= 4096:
        raise TelegramError("The Telegram message must have 1–4096 characters.")
    return message


def _send(message):
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token) or not re.fullmatch(r"-?[1-9][0-9]{0,15}", chat_id):
        raise TelegramError("Set TELEGRAM_BOT_TOKEN and a numeric TELEGRAM_CHAT_ID on the module server.")
    response = requests.post(
        f"{API_URL}/bot{token}/sendMessage",
        json={"chat_id": int(chat_id), "text": message, "link_preview_options": {"is_disabled": True}},
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise TelegramError(f"Telegram Bot API returned HTTP {response.status_code}.")
    payload = response.json()
    result = payload.get("result") if isinstance(payload, dict) and payload.get("ok") is True else None
    if not isinstance(result, dict) or type(result.get("message_id")) is not int or result["message_id"] < 0:
        raise TelegramError("Telegram did not acknowledge the notification.")


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        if not isinstance(request, dict) or not isinstance(request.get("params", {}), dict):
            raise TelegramError("Invalid Telegram workflow request.")
        message = _message(request.get("data"), request.get("params", {}).get("message_template", ""))
        _send(message)
        return {"data": True}
    except TelegramError as exc:
        return {"data": False, "error": str(exc)}
    except requests.RequestException:
        return {"data": False, "error": "Telegram request failed or returned invalid JSON."}
    except (ValueError, TypeError, TemplateError):
        return {"data": False, "error": "Invalid Telegram workflow request, template or response."}


def introspection():
    return {"topics": ["Messaging and notifications"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
