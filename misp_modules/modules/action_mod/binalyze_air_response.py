"""Request containment or approved event-log collection for a single Binalyze AIR asset."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "binalyze_air_response"
REFERENCE = "https://docs.binalyze.com/"
returns = "data"
moduleconfig = {
    "params": {
        "operation": {"type": "string", "description": "isolate, release or collect_event_logs"},
        "asset_id": {"type": "string", "description": "Exact AIR asset ID"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Binalyze AIR Endpoint Response",
    "description": "Request containment or approved event-log collection for a single Binalyze AIR asset.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Binalyze AIR API credentials on the module server"],
    "references": [
        REFERENCE,
        "https://kb.binalyze.ai/air/features/api/assertions-field-required-for-filter-based-api-endpoints.html",
    ],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _origin():
    value = os.getenv("BINALYZE_AIR_URL", "").strip().rstrip("/")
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
        raise ResponseError("Set BINALYZE_AIR_URL to the HTTPS API origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Binalyze AIR Endpoint Response"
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


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
_ISOLATION = "/api/public/assets/tasks/isolation"
_ACQUISITION = "/api/public/acquisitions/acquire"


def _identifier(value, label):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ResponseError(f"Specify a valid Binalyze AIR {label}.")
    return value


def _plan(params):
    operation = params.get("operation")
    if operation not in ("isolate", "release", "collect_event_logs"):
        raise ResponseError("Choose isolate, release or collect_event_logs.")
    return operation, _identifier(params.get("asset_id"), "asset ID")


def _apply(operation, target, event_uuid):
    origin = _origin()
    token = _secret("BINALYZE_AIR_API_TOKEN")
    org = os.getenv("BINALYZE_AIR_ORGANIZATION_ID", "")
    if not re.fullmatch(r"[0-9]{1,10}", org):
        raise ResponseError("Set BINALYZE_AIR_ORGANIZATION_ID to a numeric AIR organization ID.")
    organization = int(org)
    payload = {
        "assertions": {"failIfNumberOfAssetsGreaterThan": 1},
        "filter": {"includedEndpointIds": [target], "organizationIds": [organization]},
    }
    if operation == "collect_event_logs":
        path = _ACQUISITION
        case = _identifier(os.getenv("BINALYZE_AIR_CASE_ID"), "case ID on the module server")
        payload.update(
            caseId=case,
            acquisitionProfileId="event-logs",
            taskName=f"MISP {event_uuid} event logs",
            taskConfig={"choice": "use-policy"},
            droneConfig={
                "autoPilot": False,
                "enabled": False,
                "mitreEnabled": False,
                "analyzers": [],
                "keywords": [],
                "minScore": 0,
            },
            eventLogRecordsConfig={"startDate": None, "endDate": None, "maxEventCount": 2000},
            schedulerConfig={"when": "now"},
        )
    else:
        path = _ISOLATION
        payload["enabled"] = operation == "isolate"
    response = requests.post(
        origin + path,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        json=payload,
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code not in (200, 201, 202):
        raise ResponseError(f"Binalyze AIR returned HTTP {response.status_code}. Check the task before retrying.")
    body = response.json()
    if (
        not isinstance(body, dict)
        or body.get("success") is not True
        or body.get("errors")
        or not isinstance(tasks := body.get("result"), list)
        or len(tasks) != 1
        or not isinstance(task := tasks[0], dict)
    ):
        raise ResponseError("Binalyze AIR did not acknowledge a single task. Check the console before retrying.")
    if ("endpointId" in task and task["endpointId"] != target) or (
        "organizationId" in task and task["organizationId"] != organization
    ):
        raise ResponseError("Binalyze AIR acknowledged a different target. Check the console before retrying.")
    task_id = _identifier(task.get("taskId") or task.get("_id"), "task ID in the acknowledgement")
    return {"status": "requested", "task_id": task_id}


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
        return {"error": "Binalyze AIR request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Binalyze AIR request, configuration or response. Check the console before retrying."}


def introspection():
    return {"topics": ["Endpoint security"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
