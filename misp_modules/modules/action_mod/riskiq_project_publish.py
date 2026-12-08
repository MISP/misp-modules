"""Publish an explicit indicator to a fixed legacy RiskIQ PassiveTotal project."""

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

RESULT_KEY = "riskiq_project_publish"
REFERENCE = "https://github.com/PassiveTotal/python_api/blob/master/passivetotal/libs/artifacts.py"
returns = "data"
moduleconfig = {
    "params": {
        "artifact_type": {"type": "string", "description": "ip, domain or url"},
        "value": {"type": "string", "description": "Explicit indicator to publish"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "RiskIQ Project Artifact Publish",
    "description": "Publish an explicit indicator to a fixed legacy RiskIQ PassiveTotal project.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "RiskIQ API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _api_url():
    value = os.getenv("RISKIQ_PROJECT_URL", "").strip().rstrip("/")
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
        raise ResponseError("Set RISKIQ_PROJECT_URL to the HTTPS origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "RiskIQ Project Artifact Publish"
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
    kind = str(params.get("artifact_type", "")).strip().lower()
    value = params.get("value", "")
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 2048
        or any(ord(char) <= 32 or ord(char) == 127 or char in "\\<>" for char in value)
    ):
        raise ResponseError("Supply one exact indicator without whitespace.")
    if kind == "domain":
        value = _hostname(value)
    elif kind == "ip":
        value = str(ip_address(value))
        if "%" in value:
            raise ResponseError("Use an address without an IPv6 zone identifier.")
    elif kind == "url":
        url = urlsplit(value)
        if (
            url.scheme not in {"http", "https"}
            or not url.hostname
            or url.username is not None
            or "#" in value
            or url.port == 0
        ):
            raise ResponseError("Use an HTTP(S) URL without credentials or a fragment.")
        try:
            ip_address(url.hostname)
        except ValueError:
            _hostname(url.hostname)
    else:
        raise ResponseError("artifact_type must be ip, domain or url.")
    return kind, value


def _apply(target):
    project = os.getenv("RISKIQ_PROJECT_GUID", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", project):
        raise ResponseError("Set RISKIQ_PROJECT_GUID to the existing publication project ID.")
    username = _secret("RISKIQ_PROJECT_USERNAME")
    if ":" in username:
        raise ResponseError("RISKIQ_PROJECT_USERNAME cannot contain a colon.")
    endpoint = f"{_api_url()}/v2/artifact"
    options = {
        "auth": (username, _secret("RISKIQ_PROJECT_API_KEY")),
        "timeout": (5, 30),
        "allow_redirects": False,
    }
    # The legacy API infers the artifact type from the query string.
    payload = {"project": project, "query": target}
    response = requests.get(endpoint, params=payload, **options)
    if response.status_code == 200:
        existing = response.json()
        matches = existing.get("artifacts", [existing] if "guid" in existing else None)
        if not isinstance(matches, list) or len(matches) > 1:
            raise ResponseError("RiskIQ returned an ambiguous project lookup.")
        if matches:
            artifact = matches[0]
            if artifact.get("query") != target or not re.fullmatch(
                r"[A-Za-z0-9_-]{1,128}", str(artifact.get("guid", ""))
            ):
                raise ResponseError("RiskIQ returned an unexpected artifact.")
            return {"status": "already_present", "artifact_id": artifact["guid"]}
    elif response.status_code != 404 or "json" not in response.headers.get("Content-Type", "").lower():
        raise ResponseError(f"RiskIQ rejected the project lookup (HTTP {response.status_code}).")
    response = requests.put(endpoint, json=payload, **options)
    if response.status_code not in (200, 201):
        raise ResponseError(f"RiskIQ rejected the project publication (HTTP {response.status_code}).")
    artifact_id = response.json().get("guid")
    if not isinstance(artifact_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", artifact_id):
        raise ResponseError("RiskIQ did not return an artifact ID. Check the project before retrying.")
    return {"status": "published", "artifact_id": artifact_id}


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
        return {"error": "RiskIQ request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid RiskIQ request, configuration or response. Check the console before retrying."}


def introspection():
    return {"config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
