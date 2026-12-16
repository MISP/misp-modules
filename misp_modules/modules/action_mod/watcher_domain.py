"""Manage event-owned entries in Watcher Legitimate Domains and Website Monitoring."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.network_acl import _hostname
from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "watcher_domain"
REFERENCE = "https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/Watcher"
returns = "data"
moduleconfig = {
    "params": {
        "domain": {"type": "string", "description": "Exact domain name"},
        "operation": {"type": "string", "description": "upsert, remove or transfer"},
        "collection": {"type": "string", "description": "legitimate or monitoring"},
        "repurchased": {"type": "string", "description": "true or false for the legitimate collection"},
        "legitimacy": {"type": "string", "description": "2 through 6 for the monitoring collection"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Watcher Domain Response",
    "description": "Manage event-owned entries in Watcher Legitimate Domains and Website Monitoring.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Watcher API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _api_url():
    value = os.getenv("WATCHER_URL", "").strip().rstrip("/")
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
        raise ResponseError("Set WATCHER_URL to the HTTPS origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Watcher Domain Response"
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


COLLECTIONS = {
    "legitimate": "common/legitimate_domains",
    "monitoring": "site_monitoring/site",
}


def _plan(params):
    domain = _hostname(str(params.get("domain", "")).strip())
    collection = str(params.get("collection", "")).strip().lower()
    operation = str(params.get("operation", "")).strip().lower()
    if collection not in COLLECTIONS or operation not in {"upsert", "remove", "transfer"}:
        raise ResponseError("Choose upsert, remove or transfer and the legitimate or monitoring collection.")
    if operation == "remove":
        return operation, {"domain": domain, "collection": collection}
    if collection == "legitimate":
        repurchased = str(params.get("repurchased", "")).strip().lower()
        if repurchased not in {"true", "false"}:
            raise ResponseError("repurchased must be true or false for the legitimate collection.")
        fields = {"repurchased": repurchased == "true"}
    else:
        legitimacy = str(params.get("legitimacy", "")).strip()
        if legitimacy not in {"2", "3", "4", "5", "6"}:
            raise ResponseError("legitimacy must be between 2 and 6 for the monitoring collection.")
        fields = {"legitimacy": int(legitimacy)}
    return operation, {"domain": domain, "collection": collection, **fields}


def _request(method, url, headers, expected, **kwargs):
    response = requests.request(method, url, headers=headers, timeout=(5, 30), allow_redirects=False, **kwargs)
    if response.status_code not in expected:
        raise ResponseError(
            f"Watcher did not confirm the operation (HTTP {response.status_code}). Check Watcher before retrying."
        )
    return response


def _find(endpoint, headers, domain, event_uuid):
    url = endpoint
    fixed = urlsplit(endpoint)
    params = {"search": domain}
    records = []
    visited = set()
    for _ in range(25):
        if url in visited:
            raise ResponseError("Watcher returned a pagination loop.")
        visited.add(url)
        body = _request("GET", url, headers, {200}, params=params).json()
        rows = body.get("results") if isinstance(body, dict) else body
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ResponseError("Watcher returned an invalid domain list.")
        records.extend(record for record in rows if str(record.get("domain_name", "")).lower().rstrip(".") == domain)
        next_page = body.get("next") if isinstance(body, dict) else None
        if not next_page:
            break
        if not isinstance(next_page, str):
            raise ResponseError("Watcher returned an invalid pagination link.")
        url = urljoin(endpoint, next_page)
        parsed = urlsplit(url)
        if (parsed.scheme, parsed.netloc, parsed.path) != (fixed.scheme, fixed.netloc, fixed.path) or parsed.fragment:
            raise ResponseError("Watcher returned a pagination link outside the configured collection.")
        params = None
    else:
        raise ResponseError("Watcher exceeded the pagination limit.")
    if len(records) > 1:
        raise ResponseError("More than one Watcher record matched the domain.")
    if not records:
        return None
    record = records[0]
    if record.get("ticket_id") != event_uuid:
        raise ResponseError("The Watcher entry belongs to a different ticket.")
    if type(record.get("id")) is not int or record["id"] <= 0:
        raise ResponseError("Watcher did not return a valid entry ID.")
    return record


def _upsert(endpoint, headers, existing, target, event_uuid):
    legitimate = target["collection"] == "legitimate"
    field = "repurchased" if legitimate else "legitimacy"
    fields = {field: target[field]}
    if existing is None:
        fields.update(domain_name=target["domain"], ticket_id=event_uuid)
        if not legitimate:
            fields.update(action="add", takedown_request=False, legal_team=False, blocking_request=False)
        _request("POST", endpoint, headers, {200, 201}, json=fields)
        return "added"
    if existing.get(field) != target[field]:
        _request("PATCH", f"{endpoint}{existing['id']}/", headers, {200, 204}, json=fields)
        return "updated"
    return "already_present"


def _apply(operation, target, event_uuid):
    base = _api_url()
    headers = {"Authorization": f"Token {_secret('WATCHER_API_TOKEN')}"}
    domain, collection = target["domain"], target["collection"]
    endpoint = f"{base}/api/{COLLECTIONS[collection]}/"
    existing = _find(endpoint, headers, domain, event_uuid)
    if operation == "remove":
        if existing is None:
            return {"status": "already_absent"}
        _request("DELETE", f"{endpoint}{existing['id']}/", headers, {200, 204})
        return {"status": "removed"}
    if operation == "upsert":
        return {"status": _upsert(endpoint, headers, existing, target, event_uuid)}
    other = "monitoring" if collection == "legitimate" else "legitimate"
    source_url = f"{base}/api/{COLLECTIONS[other]}/"
    source = _find(source_url, headers, domain, event_uuid)
    if source is None and existing is None:
        raise ResponseError("No matching source entry is available to transfer.")
    _upsert(endpoint, headers, existing, target, event_uuid)
    if source is not None:
        _request("DELETE", f"{source_url}{source['id']}/", headers, {200, 204})
    return {"status": "transferred" if source is not None else "already_transferred"}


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
            outcome = _apply(operation, target, event_uuid)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Watcher request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Watcher request, configuration or response. Check the console before retrying."}


def introspection():
    return {"topics": ["Domains and WHOIS"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
