"""Summarize Gatewatcher CTI Identity exposure for one configured organization domain."""

import json
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.network_acl import _hostname
from misp_modules.lib.observation_times import observation_datetime, set_observation_window

RESULT_KEY = "gatewatcher_cti_exposure"
REFERENCE = "https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/Gatewatcher_CTI"
returns = "data"
moduleconfig = {
    "params": {
        "domain": {"type": "string", "description": "Configured organization domain"},
        "minutes": {"type": "string", "description": "Lookback in minutes, defaults to 60 and accepts up to 10080"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Gatewatcher CTI Exposure Summary",
    "description": "Summarize Gatewatcher CTI Identity exposure for one configured organization domain.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Gatewatcher CTI API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _api_url():
    value = os.getenv("GATEWATCHER_CTI_URL", "https://api.client.lastinfosec.com").strip().rstrip("/")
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
        raise ResponseError("Set GATEWATCHER_CTI_URL to the HTTPS origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Gatewatcher CTI Exposure Summary"
    obj.add_attribute("ref", value=REFERENCE, to_ids=False)
    obj.add_attribute(
        "text",
        value=json.dumps({"target": target, "operation": operation, **outcome}, sort_keys=True),
        to_ids=False,
        disable_correlation=True,
    )
    observed = datetime.now(timezone.utc)
    set_observation_window(
        obj, first=outcome.get("first_exposure_update", observed), last=outcome.get("last_exposure_update", observed)
    )
    obj.add_reference(event_uuid, "related-to")
    return json.loads(obj.to_json())


def _plan(params):
    domain = _hostname(str(params.get("domain", "")).strip())
    minutes = str(params.get("minutes") or "60").strip()
    if not re.fullmatch(r"[1-9][0-9]{0,4}", minutes) or int(minutes) > 10080:
        raise ResponseError("minutes must be between 1 and 10080.")
    return "summarize", domain


def _apply(target, params):
    approved = os.getenv("GATEWATCHER_CTI_DOMAIN", "").strip()
    if not approved or _hostname(approved) != target:
        raise ResponseError("Set GATEWATCHER_CTI_DOMAIN to the organization domain to monitor.")
    minutes = int(params.get("minutes") or 60)
    now = datetime.now(timezone.utc)
    since = now - timedelta(minutes=minutes)
    response = requests.get(
        f"{_api_url()}/v2/lis/leaked_emails/get_by_domain/{target}",
        params={"api_key": _secret("GATEWATCHER_CTI_API_KEY"), "headers": True, "added_after": since.isoformat()},
        timeout=(5, 30),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ResponseError(f"Gatewatcher rejected the exposure lookup (HTTP {response.status_code}).")
    exposures = response.json().get("message")
    if not isinstance(exposures, list) or any(not isinstance(item, dict) for item in exposures):
        raise ResponseError("Gatewatcher returned an invalid exposure summary.")
    accounts = set()
    timestamps = []
    for item in exposures:
        email = item.get("Value")
        if not isinstance(email, str) or email.count("@") != 1:
            continue
        name, _, domain = email.rpartition("@")
        if not name or domain.lower().rstrip(".") != target:
            continue
        accounts.add(email.casefold())
        changed = observation_datetime(item.get("ModificationDate"))
        if changed and since <= changed <= now:
            timestamps.append(changed)
    result = {"status": "summarized", "affected_account_count": len(accounts), "lookback_minutes": minutes}
    if timestamps:
        result.update(
            first_exposure_update=min(timestamps).isoformat(),
            last_exposure_update=max(timestamps).isoformat(),
        )
    return result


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
        return {"error": "Gatewatcher CTI request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {
            "error": "Invalid Gatewatcher CTI request, configuration or response. Check the console before retrying."
        }


def introspection():
    return {"topics": ["Data breaches and exposure"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
