"""Submit one public IP abuse report with selected categories."""

import json
import os
import re
from datetime import datetime, timezone
from ipaddress import ip_address
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "abuseipdb_report"
REFERENCE = "https://docs.abuseipdb.com/#report-endpoint"
returns = "data"
moduleconfig = {
    "params": {
        "ip": {"type": "string", "description": "Public IPv4 or IPv6 address"},
        "categories": {"type": "string", "description": "Comma-separated AbuseIPDB category IDs"},
        "comment": {"type": "string", "description": "Optional explicitly reviewed public comment"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "AbuseIPDB IP Report",
    "description": "Submit one public IP abuse report with selected categories.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "AbuseIPDB API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "AbuseIPDB IP Report"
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
    raw_ip = str(params.get("ip", "")).strip()
    try:
        ip = ip_address(raw_ip)
    except ValueError:
        raise ResponseError("ip must be a public IPv4 or IPv6 address.") from None
    if not ip.is_global or ip.is_multicast or getattr(ip, "scope_id", None) is not None:
        raise ResponseError("ip must be a public IPv4 or IPv6 address.")
    raw_categories = str(params.get("categories", "")).strip()
    if not re.fullmatch(r"[0-9]{1,2}(?: *, *[0-9]{1,2}){0,22}", raw_categories):
        raise ResponseError("Supply one or more comma-separated AbuseIPDB categories from 1 to 23.")
    categories = sorted({int(category) for category in raw_categories.split(",")})
    if any(not 1 <= category <= 23 for category in categories):
        raise ResponseError("AbuseIPDB categories must be between 1 and 23.")
    comment = params.get("comment", "")
    if (
        not isinstance(comment, str)
        or len(comment) > 1024
        or any(ord(char) < 32 and char not in "\t\n\r" for char in comment)
    ):
        raise ResponseError("comment must be explicitly reviewed text up to 1024 characters.")
    return "report", {"ip": str(ip), "categories": categories}


def _apply(target, params):
    form = {"ip": target["ip"], "categories": ",".join(map(str, target["categories"]))}
    if comment := params.get("comment"):
        form["comment"] = comment
    response = requests.post(
        "https://api.abuseipdb.com/api/v2/report",
        headers={"Key": _secret("ABUSEIPDB_API_KEY"), "Accept": "application/json"},
        data=form,
        timeout=(5, 30),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ResponseError(f"AbuseIPDB rejected the report (HTTP {response.status_code}).")
    report = response.json().get("data")
    if not isinstance(report, dict) or ip_address(report["ipAddress"]) != ip_address(target["ip"]):
        raise ResponseError("AbuseIPDB returned an unexpected IP. Check the console before retrying.")
    score = report.get("abuseConfidenceScore")
    if type(score) is not int or not 0 <= score <= 100:
        raise ResponseError("AbuseIPDB returned an invalid score. Check the console before retrying.")
    return {"status": "reported", "abuse_confidence_score": score}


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
            outcome = _apply(target, params)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "AbuseIPDB request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid AbuseIPDB request, configuration or response. Check the console before retrying."}


def introspection():
    return {"topics": ["Blocklists and reputation", "Indicator sharing"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
