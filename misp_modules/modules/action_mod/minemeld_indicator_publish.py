"""Publish one IP, domain or URL indicator to an existing self-hosted MineMeld LocalDB node."""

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

RESULT_KEY = "minemeld_indicator_publish"
REFERENCE = "https://github.com/PaloAltoNetworks/minemeld-core/blob/master/minemeld/flask/configdataapi.py"
returns = "data"
moduleconfig = {
    "params": {
        "operation": {"type": "string", "description": "ip, domain or url as the indicator type"},
        "value": {"type": "string", "description": "One IP address, domain or HTTP(S) URL"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "MineMeld LocalDB Indicator Publish",
    "description": "Publish one IP, domain or URL indicator to an existing self-hosted MineMeld LocalDB node.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "MineMeld API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _origin():
    value = os.getenv("MINEMELD_URL", "").strip().rstrip("/")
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
        raise ResponseError("Set MINEMELD_URL to the HTTPS API origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "MineMeld LocalDB Indicator Publish"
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
    kind, value = params.get("operation"), params.get("value")
    if kind not in ("ip", "domain", "url"):
        raise ResponseError("Choose ip, domain or url as the indicator type.")
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 2048
        or any(ord(c) <= 32 or ord(c) == 127 for c in value)
    ):
        raise ResponseError("Specify one indicator value without whitespace or control characters.")
    if kind == "ip":
        if "%" in value:
            raise ResponseError("Specify an IP address without a scope ID.")
        return kind, str(ip_address(value))
    if kind == "domain":
        return kind, _hostname(value)
    parsed = urlsplit(value)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.fragment
        or parsed.port == 0
    ):
        raise ResponseError("Specify an HTTP or HTTPS URL without user information or a fragment.")
    return kind, value


def _apply(operation, target, event_uuid):
    origin = _origin()
    node = os.getenv("MINEMELD_LOCALDB_NODE", "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", node):
        raise ResponseError("Set MINEMELD_LOCALDB_NODE to a valid LocalDB node name on the module server.")
    auth = (_secret("MINEMELD_USERNAME"), _secret("MINEMELD_PASSWORD"))
    if ":" in auth[0]:
        raise ResponseError("MINEMELD_USERNAME must be a valid MineMeld user name.")
    kind = f"IPv{ip_address(target).version}" if operation == "ip" else ("URL" if operation == "url" else "domain")
    ttl = os.getenv("MINEMELD_INDICATOR_TTL", "86400")
    if not re.fullmatch(r"[0-9]{1,7}", ttl) or not 1 <= int(ttl) <= 604800:
        raise ResponseError("MINEMELD_INDICATOR_TTL must be a number of seconds from 1 to 604800.")
    payload = {
        "indicator": target,
        "type": kind,
        "comment": f"MISP event {event_uuid}",
        "share_level": "red",
        "confidence": 100,
        "ttl": int(ttl),
    }
    response = requests.post(
        f"{origin}/config/data/{node}_indicators/append",
        auth=auth,
        headers={"Accept": "application/json"},
        params={"h": node, "t": "localdb"},
        json=payload,
        timeout=(4, 12),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ResponseError(f"MineMeld returned HTTP {response.status_code}. Check the LocalDB node before retrying.")
    data = response.json()
    if not isinstance(data, dict) or data.get("result") != "ok" or data.get("error"):
        raise ResponseError("MineMeld did not acknowledge the LocalDB update.")
    return {"status": "published", "node": node, "indicator_type": kind, "ttl": int(ttl)}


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
        if isinstance(event, dict):
            event = event.get("Event", event)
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
            outcome = _apply(operation, target, event_uuid)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "MineMeld request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid MineMeld request, configuration or response. Check the console before retrying."}


def introspection():
    return {"topics": ["Blocklists and reputation", "Indicator sharing"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
