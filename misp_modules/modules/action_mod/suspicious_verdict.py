"""Set the classification on one existing Suspicious investigation."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "suspicious_verdict"
REFERENCE = "https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/Suspicious"
returns = "data"
moduleconfig = {
    "params": {
        "investigation_id": {"type": "string", "description": "Positive Suspicious investigation ID"},
        "verdict": {"type": "string", "description": "SAFE, SUSPICIOUS or DANGEROUS"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Suspicious Investigation Verdict",
    "description": "Set the classification on one existing Suspicious investigation.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Suspicious API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _api_url():
    value = os.getenv("SUSPICIOUS_URL", "").strip().rstrip("/")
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
        raise ResponseError("Set SUSPICIOUS_URL to the HTTPS origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Suspicious Investigation Verdict"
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
    case_id = str(params.get("investigation_id", "")).strip()
    if not re.fullmatch(r"[1-9][0-9]{0,17}", case_id):
        raise ResponseError("investigation_id must be a positive Suspicious ID.")
    verdict = str(params.get("verdict", "")).strip().upper()
    if verdict not in {"SAFE", "SUSPICIOUS", "DANGEROUS"}:
        raise ResponseError("verdict must be SAFE, SUSPICIOUS or DANGEROUS.")
    return verdict, case_id


def _apply(operation, target):
    response = requests.patch(
        f"{_api_url()}/api/investigations/{target}/edit-global/",
        headers={"Authorization": f"Token {_secret('SUSPICIOUS_API_TOKEN')}", "Accept": "application/json"},
        json={"score": 10, "confidence": 100, "classification": operation},
        timeout=(5, 30),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ResponseError(f"Suspicious rejected the verdict update (HTTP {response.status_code}).")
    return {"status": "updated", "classification": operation}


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
        return {"error": "Suspicious request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Suspicious request, configuration or response. Check the console before retrying."}


def introspection():
    return {"config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
