import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://apilayer.net/api/check"
mispattributes = {"input": ["email-src", "email-dst", "email"], "format": "misp_standard"}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Mailboxlayer Email Metadata",
    "description": "Check email syntax and domain metadata using Mailboxlayer.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Mailboxlayer Email Metadata credentials"],
    "features": (
        "Sends the complete email address and API key as HTTPS query parameters, which can appear "
        "in request logs. SMTP probing is disabled. Results do not confirm mailbox existence. For "
        "domain-only disclosure use a local or domain-only alternative."
    ),
    "references": ["https://docs.apilayer.com/mailboxlayer/docs/quickstart-guide"],
    "input": "email-src, email-dst, email",
    "output": "Returns an annotation containing available syntax, MX, disposable and free provider flags.",
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for Mailboxlayer Email Metadata."}
    apikey = config["apikey"].strip()
    if (
        len(value) > 254
        or not re.fullmatch(r"[^@\s]{1,64}@[^@\s./]+(?:\.[^@\s./]+)+", value)
        or not value.isprintable()
    ):
        return {"error": "Expected a single email address."}
    response = requests.get(
        API_URL, params={"email": value, "access_key": apikey, "smtp": 0}, timeout=(5, 15), allow_redirects=False
    )
    if response.status_code != 200:
        return {"error": f"Mailboxlayer Email Metadata returned HTTP {response.status_code}."}
    data = response.json()
    if not isinstance(data, dict) or data.get("email") != value or not isinstance(data.get("format_valid"), bool):
        return {"error": "Invalid or mismatched Mailboxlayer reply."}
    lines = ["Mailboxlayer"]
    for field, label in (
        ("format_valid", "Valid format"),
        ("mx_found", "MX found"),
        ("disposable", "Disposable"),
        ("free", "Free provider"),
    ):
        flag = data.get(field)
        if isinstance(flag, bool):
            lines.append(label + ": " + ("yes" if flag else "no"))
    obj = MISPObject("annotation")
    obj.add_attribute("text", value="\n".join(lines), to_ids=False, disable_correlation=True)
    return obj


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request["attribute"]
        if (
            not isinstance(attribute, dict)
            or not check_input_attribute(attribute)
            or attribute["type"] not in mispattributes["input"]
            or not isinstance(attribute["uuid"], str)
            or not isinstance(attribute["value"], str)
            or not attribute["value"].strip()
        ):
            return {"error": "Expected a supported MISP attribute with a value and UUID."}
        UUID(attribute["uuid"])
        event = MISPEvent()
        source = event.add_attribute(**attribute)
        result = _expand(attribute["value"].strip(), request.get("config"))
        if isinstance(result, dict):
            return result
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Mailboxlayer Email Metadata request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Mailboxlayer Email Metadata request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
