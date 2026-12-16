"""Submit a reviewed phishing URL to a contracted Netcraft takedown endpoint."""

import json
import os
import re
from datetime import datetime, timezone
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.network_acl import _hostname
from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "netcraft_takedown"
REFERENCE = "https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/Netcraft"
returns = "data"
moduleconfig = {
    "params": {
        "value": {"type": "string", "description": "Exact public HTTP(S) URL or hostname"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Netcraft Takedown Request",
    "description": "Submit a reviewed phishing URL to a contracted Netcraft takedown endpoint.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Netcraft API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _api_url():
    value = os.getenv("NETCRAFT_TAKEDOWN_URL", "").strip()
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or not parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.port == 0
        or any(ord(char) <= 32 or ord(char) == 127 or char in "\\<>" for char in value)
    ):
        raise ResponseError("Set NETCRAFT_TAKEDOWN_URL to the HTTPS submission URL on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Netcraft Takedown Request"
    obj.add_attribute("ref", value=REFERENCE, to_ids=False)
    obj.add_attribute(
        "text",
        value=json.dumps({"target": target, "operation": operation, **outcome}, sort_keys=True),
        to_ids=False,
        disable_correlation=True,
    )
    observed = datetime.now(timezone.utc)
    set_observation_window(obj, first=observed, last=observed)
    obj.add_reference(event_uuid, "related-to")
    return json.loads(obj.to_json())


def _plan(params):
    value = params.get("value", "")
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 2048
        or any(ord(char) <= 32 or ord(char) == 127 or char in "\\<>" for char in value)
    ):
        raise ResponseError("Supply one exact HTTP(S) URL or hostname.")
    if "://" not in value:
        value = f"https://{_hostname(value)}"
    url = urlsplit(value)
    if (
        url.scheme not in {"http", "https"}
        or not url.hostname
        or url.username is not None
        or "#" in value
        or url.port == 0
    ):
        raise ResponseError("Supply one HTTP(S) URL without credentials or a fragment.")
    try:
        address = ip_address(url.hostname)
    except ValueError:
        host = _hostname(url.hostname)
        if host.endswith((".localhost", ".local", ".internal", ".invalid", ".test")):
            raise ResponseError("The reported URL must use a public hostname.")
    else:
        if not address.is_global or address.is_multicast or getattr(address, "scope_id", None) is not None:
            raise ResponseError("The reported URL must use a public address.")
    return "request_takedown", value


def _apply(target):
    headers = {"User-Agent": "MISP-Modules-Netcraft"}
    auth = None
    if os.getenv("NETCRAFT_TAKEDOWN_USERNAME"):
        auth = (_secret("NETCRAFT_TAKEDOWN_USERNAME"), _secret("NETCRAFT_TAKEDOWN_PASSWORD"))
        if ":" in auth[0]:
            raise ResponseError("NETCRAFT_TAKEDOWN_USERNAME cannot contain a colon.")
    else:
        headers["Authorization"] = f"Bearer {_secret('NETCRAFT_TAKEDOWN_API_TOKEN')}"
    response = requests.post(
        _api_url(),
        auth=auth,
        headers=headers,
        data={"attack": target, "comment": "Reviewed takedown request from MISP"},
        timeout=(5, 30),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ResponseError(f"Netcraft rejected the request (HTTP {response.status_code}).")
    return {"status": "takedown_requested"}


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        if not isinstance(request, dict) or not isinstance(params := request.get("params"), dict):
            raise ResponseError("The workflow request and params must be objects.")
        if set(params) - moduleconfig["params"].keys():
            raise ResponseError("Unsupported workflow parameters. Configure API access on the module server.")
        event = request.get("data")
        if isinstance(event, list) and len(event) == 1:
            event = event[0]
        if isinstance(event, dict) and isinstance(event.get("Event"), dict):
            event = event["Event"]
        if not isinstance(event, dict) or event.get("deleted") in (True, "1", "true"):
            raise ResponseError("Select one active MISP event.")
        event_uuid = str(UUID(event["uuid"]))
        mode = params.get("dry_run")
        mode = "true" if mode in (None, "") else str(mode).strip().lower()
        if mode not in ("true", "false"):
            raise ResponseError("dry_run must be true or false.")
        operation, target = _plan(params)
        result = {"dry_run": mode == "true", "event_uuid": event_uuid, "operation": operation, "target": target}
        if mode == "false":
            outcome = _apply(target)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Netcraft request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Netcraft request, configuration or response. Check the console before retrying."}


def introspection():
    return {
        "topics": ["Email and phishing", "Takedowns", "URLs and web archives"],
        "config": moduleconfig,
    }


def version():
    return dict(moduleinfo, config=moduleconfig)
