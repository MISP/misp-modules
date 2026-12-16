"""Close a ZeroFox alert or request a takedown for an existing alert."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "zerofox_alert_action"
REFERENCE = "https://api.zerofox.com/1.0/docs/"
returns = "data"
moduleconfig = {
    "params": {
        "alert_id": {"type": "string", "description": "Positive ZeroFox alert ID"},
        "operation": {"type": "string", "description": "close or request_takedown"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "ZeroFox Alert Response",
    "description": "Close a ZeroFox alert or request a takedown for an existing alert.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "ZeroFox API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _api_url():
    value = os.getenv("ZEROFOX_URL", "https://api.zerofox.com").strip().rstrip("/")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.port == 0
        or any(ord(char) <= 32 or ord(char) == 127 or char in "\\<>" for char in value)
    ):
        raise ResponseError("Set ZEROFOX_URL to the HTTPS origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "ZeroFox Alert Response"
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
    alert_id = str(params.get("alert_id", "")).strip()
    if not re.fullmatch(r"[1-9][0-9]{0,17}", alert_id):
        raise ResponseError("alert_id must be a positive ZeroFox alert ID.")
    operation = str(params.get("operation", "")).strip().lower()
    if operation not in {"close", "request_takedown"}:
        raise ResponseError("operation must be close or request_takedown.")
    return operation, alert_id


def _apply(operation, target):
    response = requests.post(
        f"{_api_url()}/1.0/alerts/{target}/{operation}/",
        headers={"Authorization": f"Token {_secret('ZEROFOX_API_TOKEN')}"},
        timeout=(5, 30),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ResponseError(f"ZeroFox rejected the alert action (HTTP {response.status_code}).")
    return {"status": "closed" if operation == "close" else "takedown_requested"}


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
            outcome = _apply(operation, target)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "ZeroFox request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid ZeroFox request, configuration or response. Check the console before retrying."}


def introspection():
    return {"topics": ["Alerts and incidents", "Takedowns"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
