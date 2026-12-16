"""Request isolation or release and read the reported isolation state for one HarfangLab agent."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "harfanglab_containment"
REFERENCE = "https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/HarfangLab"
returns = "data"
moduleconfig = {
    "params": {
        "operation": {"type": "string", "description": "isolate, release or status"},
        "agent_id": {"type": "string", "description": "Exact HarfangLab agent ID"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "HarfangLab Endpoint Containment",
    "description": "Request isolation or release and read the reported isolation state for one HarfangLab agent.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "HarfangLab API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _origin():
    value = os.getenv("HARFANGLAB_URL", "").strip().rstrip("/")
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
        raise ResponseError("Set HARFANGLAB_URL to the HTTPS API origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "HarfangLab Endpoint Containment"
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


_AGENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")


def _plan(params):
    operation, target = params.get("operation"), params.get("agent_id")
    if operation not in ("isolate", "release", "status"):
        raise ResponseError("Choose isolate, release or status.")
    if not isinstance(target, str) or not _AGENT_ID.fullmatch(target):
        raise ResponseError("Specify one exact HarfangLab agent ID.")
    return operation, target


def _apply(operation, target):
    url = f"{_origin()}/api/data/endpoint/Agent/{target}/"
    headers = {"Authorization": f"Token {_secret('HARFANGLAB_API_TOKEN')}", "Accept": "application/json"}
    if operation == "status":
        response = requests.get(url, headers=headers, timeout=(5, 15), allow_redirects=False)
    else:
        suffix = "isolate/" if operation == "isolate" else "deisolate/"
        response = requests.post(url + suffix, headers=headers, timeout=(5, 15), allow_redirects=False)
    if response.status_code != 200:
        raise ResponseError(f"HarfangLab returned HTTP {response.status_code}. Check the agent before retrying.")
    data = response.json()
    if not isinstance(data, dict) or data.get("errors"):
        raise ResponseError("HarfangLab returned an invalid response. Check the agent before retrying.")
    if operation == "status":
        state = data.get("isolation_state")
        if type(state) is not bool:
            raise ResponseError("HarfangLab did not report an isolation state for this agent.")
        return {"status": "observed", "isolated": state}
    if data.get("policy_not_allowed"):
        raise ResponseError("HarfangLab policy declined the containment change.")
    return {"status": "requested"}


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
            outcome = _apply(operation, target)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "HarfangLab request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid HarfangLab request, configuration or response. Check the console before retrying."}


def introspection():
    return {"topics": ["Endpoint security"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
