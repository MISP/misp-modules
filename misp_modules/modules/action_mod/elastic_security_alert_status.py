"""Set an explicit set of Elastic Security detection alerts to a workflow status."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "elastic_security_alert_status"
REFERENCE = "https://www.elastic.co/docs/api/doc/kibana/operation/operation-setalertsstatus"
returns = "data"
moduleconfig = {
    "params": {
        "alert_ids": {"type": "string", "description": "Comma-separated Elastic alert IDs"},
        "status": {"type": "string", "description": "open, acknowledged, in-progress or closed"},
        "reason": {"type": "string", "description": "Optional Elastic reason for closing the alerts"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Elastic Security Alert Status",
    "description": "Set an explicit set of Elastic Security detection alerts to a workflow status.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Elastic Security API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _api_url():
    value = os.getenv("ELASTIC_SECURITY_URL", "").strip().rstrip("/")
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
        raise ResponseError("Set ELASTIC_SECURITY_URL to the HTTPS origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Elastic Security Alert Status"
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
    status = str(params.get("status", "")).strip().lower()
    if status not in {"open", "acknowledged", "in-progress", "closed"}:
        raise ResponseError("status must be open, acknowledged, in-progress or closed.")
    ids = list(dict.fromkeys(item.strip() for item in str(params.get("alert_ids", "")).split(",")))
    if len(ids) > 100 or any(not re.fullmatch(r"[A-Za-z0-9_.:+/=-]{1,256}", item) for item in ids):
        raise ResponseError("Supply up to 100 explicit Elastic alert IDs as a comma-separated list.")
    reason = params.get("reason", "")
    if reason and (
        status != "closed" or not isinstance(reason, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", reason)
    ):
        raise ResponseError("reason must be an identifier and is only accepted for closed alerts.")
    return status, ids


def _apply(operation, target, params):
    space_id = os.getenv("ELASTIC_SECURITY_SPACE_ID", "").strip()
    if space_id and not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", space_id):
        raise ResponseError("Set ELASTIC_SECURITY_SPACE_ID to a valid Kibana space identifier.")
    space = f"/s/{space_id}" if space_id else ""
    payload = {"signal_ids": target, "status": operation}
    if reason := params.get("reason"):
        payload["reason"] = reason
    response = requests.post(
        f"{_api_url()}{space}/api/detection_engine/signals/status",
        headers={"Authorization": f"ApiKey {_secret('ELASTIC_SECURITY_API_KEY')}", "kbn-xsrf": "misp-modules"},
        json=payload,
        timeout=(5, 30),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ResponseError(f"Kibana rejected the alert update (HTTP {response.status_code}).")
    receipt = response.json()
    if (
        type(receipt.get("updated")) is not int
        or receipt["updated"] != len(target)
        or receipt.get("failures")
        or receipt.get("version_conflicts")
        or receipt.get("timed_out")
    ):
        raise ResponseError("Kibana did not confirm all requested updates. Check alert state before retrying.")
    return {"status": "updated", "updated_alert_count": len(target)}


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
            outcome = _apply(operation, target, params)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Elastic Security request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {
            "error": "Invalid Elastic Security request, configuration or response. Check the console before retrying."
        }


def introspection():
    return {"topics": ["Alerts and incidents", "Automation and workflows"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
