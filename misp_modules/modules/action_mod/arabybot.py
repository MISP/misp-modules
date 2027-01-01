"""Send a MISP workflow notification as a WhatsApp message through the ArabyBot API."""

import json
import os
import re

import requests
from jinja2 import TemplateError

from ._utils import utils

API_URL = "https://app.arabybot.com/api/v1/messages"
DEFAULT_TEMPLATE = "MISP event: {{ Event.info }}\nEvent UUID: {{ Event.uuid }}"
MAX_TEXT = 4096
# WhatsApp allows 1024 characters in a template message, its own words included.
MAX_VARIABLE = 800
returns = "boolean"
moduleconfig = {
    "params": {
        "recipients": {
            "type": "string",
            "description": "Comma-separated WhatsApp numbers with country code, e.g. +33123456789",
        },
        "message_template": {
            "type": "large_string",
            "description": "Plain-text Jinja2 message using the event info, UUID, date and ID",
            "value": DEFAULT_TEMPLATE,
            "jinja_supported": True,
        },
        "whatsapp_template": {
            "type": "string",
            "description": (
                "Name of an approved WhatsApp template with one body variable, which receives the message."
                " Leave empty to send an ordinary text"
            ),
        },
        "whatsapp_template_language": {
            "type": "string",
            "description": "Language code of the WhatsApp template",
            "value": "en",
        },
        "sender_number": {
            "type": "string",
            "description": "Number to send from, when the ArabyBot account has more than one",
        },
    },
    "blocking": False,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "ArabyBot",
    "name": "ArabyBot WhatsApp Notification",
    "description": "Send an event notification to WhatsApp numbers through ArabyBot and the WhatsApp Business API.",
    "module-type": ["action"],
    "logo": "",
    "requirements": ["requests", "An ArabyBot account with a connected WhatsApp number, and its send key"],
    "features": (
        "Set ARABYBOT_SEND_KEY on the module server. The action renders an optional Jinja2 message from selected"
        " event metadata and sends it once to each number, as an ordinary text or inside an approved WhatsApp"
        " template. WhatsApp delivers an ordinary text only within 24 hours of the recipient's last message to the"
        " sending number; a template can be sent at any time."
    ),
    "references": ["https://arabybot.com", "https://arabybot.com/guides/api-send-whatsapp-template?lang=en"],
    "input": "One MISP event in workflow data.",
    "output": "Boolean success when the API accepted the message for every number.",
}


class ArabyBotError(ValueError):
    pass


def _param(params, name, default=""):
    value = params.get(name) or default
    if not isinstance(value, str):
        raise ArabyBotError(f"The {name} parameter must be a string.")
    return value.strip()


def _number(value):
    digits = re.sub(r"[\s().-]", "", value).removeprefix("+")
    if not re.fullmatch(r"[1-9][0-9]{6,14}", digits):
        raise ArabyBotError("Write every WhatsApp number with its country code, such as +33123456789.")
    return digits


def _message(data, template):
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    event = data.get("Event", data) if isinstance(data, dict) else None
    if not isinstance(event, dict) or not any(event.get(k) for k in ("uuid", "info")):
        raise ArabyBotError("A MISP event in workflow data is required.")
    selected = {k: event[k] for k in ("info", "uuid", "date", "id") if type(event.get(k)) in (str, int)}
    message = utils.renderTemplate({"Event": selected}, template or DEFAULT_TEMPLATE).strip()
    if not message:
        raise ArabyBotError("The message is empty.")
    return message


def _crop(text, limit):
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _payload(params, message):
    payload = {}
    if sender := _param(params, "sender_number"):
        payload["from"] = _number(sender)
    if template := _param(params, "whatsapp_template"):
        # WhatsApp refuses line breaks, tabs and long runs of spaces inside a template variable.
        line = "; ".join(" ".join(part.split()) for part in message.splitlines() if part.strip())
        payload["template"] = template
        payload["language"] = _param(params, "whatsapp_template_language", "en")
        payload["variables"] = [_crop(line, MAX_VARIABLE)]
        return "template", payload
    payload["text"] = _crop(message, MAX_TEXT)
    return "text", payload


def _send(key, kind, payload):
    """Post one message and return why it failed, without the number or the key."""
    try:
        response = requests.post(
            f"{API_URL}/{kind}",
            json=payload,
            headers={"Authorization": f"Bearer {key}"},
            timeout=(5, 25),
            allow_redirects=False,
        )
        answer = response.json()
    except requests.RequestException:
        return "the request failed or returned invalid JSON"
    if not isinstance(answer, dict):
        answer = {}
    if response.status_code == 200 and answer.get("success") is True:
        return None
    if response.status_code == 202:
        return "WhatsApp did not confirm the message, which may still arrive"
    code = answer.get("error_code")
    known = isinstance(code, str) and re.fullmatch(r"[A-Z_]{2,40}", code)
    return f"HTTP {response.status_code}" + (f" {code}" if known else "")


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        if not isinstance(request, dict) or not isinstance(request.get("params", {}), dict):
            raise ArabyBotError("Invalid ArabyBot workflow request.")
        params = request.get("params", {})
        key = os.environ.get("ARABYBOT_SEND_KEY", "").strip()
        if not re.fullmatch(r"abk_[A-Za-z0-9_-]+", key):
            raise ArabyBotError("Set ARABYBOT_SEND_KEY on the module server.")
        recipients = [_number(part) for part in _param(params, "recipients").split(",") if part.strip()]
        if not recipients:
            raise ArabyBotError("Set at least one WhatsApp number in recipients.")
        kind, payload = _payload(params, _message(request.get("data"), _param(params, "message_template")))
        numbers = list(dict.fromkeys(recipients))
        errors = [error for to in numbers if (error := _send(key, kind, {"to": to, **payload}))]
        if errors:
            reasons = "; ".join(dict.fromkeys(errors))
            raise ArabyBotError(f"ArabyBot did not send to {len(errors)} of {len(numbers)} numbers: {reasons}.")
        return {"data": True}
    except ArabyBotError as exc:
        return {"data": False, "error": str(exc)}
    except (ValueError, TypeError, TemplateError):
        return {"data": False, "error": "Invalid ArabyBot workflow request or template."}


def introspection():
    return {"topics": ["Messaging and notifications"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
