"""Block one IP in a configured Cloudflare account or remove a MISP-managed block."""

import json
import os
import re
from datetime import datetime, timezone
from ipaddress import ip_address
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "cloudflare_ip_block"
REFERENCE = "https://developers.cloudflare.com/api/resources/firewall/subresources/access_rules/"
returns = "data"
moduleconfig = {
    "params": {
        "operation": {"type": "string", "description": "block or unblock"},
        "value": {"type": "string", "description": "IPv4 or IPv6 host address"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Cloudflare Account IP Block",
    "description": "Block one IP in a configured Cloudflare account or remove a MISP-managed block.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Cloudflare API credentials on the module server"],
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
    obj.comment = "Cloudflare Account IP Block"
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


_API = "https://api.cloudflare.com/client/v4"
_RULES = "/firewall/access_rules/rules"
_MARKER = "MISP Cloudflare IP Block"
_PAGE_SIZE = 50


def _plan(params):
    operation, value = params.get("operation"), params.get("value")
    if operation not in ("block", "unblock"):
        raise ResponseError("Choose block or unblock.")
    if not isinstance(value, str) or "%" in value:
        raise ResponseError("Specify one IPv4 or IPv6 address.")
    address = ip_address(value.strip())
    if address.is_unspecified or address.is_multicast:
        raise ResponseError("Specify a unicast host IP address.")
    return operation, str(address)


def _call(method, path, headers, **options):
    response = requests.request(method, _API + path, headers=headers, timeout=(4, 12), allow_redirects=False, **options)
    if response.status_code not in (200, 201):
        raise ResponseError(f"Cloudflare returned HTTP {response.status_code}. Check the rules before retrying.")
    data = response.json()
    if not isinstance(data, dict) or data.get("success") is not True or data.get("errors"):
        raise ResponseError("Cloudflare did not acknowledge the access-rule request.")
    return data


def _is_matching_block(rule, kind, target):
    config = rule.get("configuration")
    if rule.get("mode") != "block" or not isinstance(config, dict) or config.get("target") != kind:
        return False
    value = config.get("value")
    if not isinstance(value, str):
        return False
    try:
        return str(ip_address(value)) == target
    except ValueError:
        return False


def _matching_rules(path, headers, kind, target):
    filters = {"mode": "block"}
    # Cloudflare supports single-address list filters only for IPv4.
    if kind == "ip":
        filters.update({"configuration.target": "ip", "configuration.value": target, "match": "all"})
    matches = []
    for number in range(1, 6):
        data = _call("GET", path, headers, params={**filters, "page": number, "per_page": _PAGE_SIZE})
        rows = data.get("result")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ResponseError("Cloudflare returned an invalid access-rule list.")
        matches.extend(row for row in rows if _is_matching_block(row, kind, target))
        info = data.get("result_info") or {}
        pages = info.get("total_pages")
        page_size = info.get("per_page", _PAGE_SIZE)
        if type(page_size) is not int or page_size < 1:
            raise ResponseError("Cloudflare returned an invalid access-rule page size.")
        if (type(pages) is int and number >= pages) or (pages is None and len(rows) < page_size):
            return matches
    raise ResponseError("Cloudflare access-rule search exceeded five pages.")


def _rule_id(rule):
    value = rule.get("id") if isinstance(rule, dict) else None
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{32}", value):
        raise ResponseError("Cloudflare did not identify one access rule.")
    return value


def _apply(operation, target):
    account = os.getenv("CLOUDFLARE_IP_BLOCK_ACCOUNT_ID", "")
    if not re.fullmatch(r"[a-fA-F0-9]{32}", account):
        raise ResponseError("Set CLOUDFLARE_IP_BLOCK_ACCOUNT_ID to one Cloudflare account ID.")
    path = f"/accounts/{account}{_RULES}"
    headers = {"Authorization": f"Bearer {_secret('CLOUDFLARE_IP_BLOCK_API_TOKEN')}", "Accept": "application/json"}
    kind = "ip6" if ip_address(target).version == 6 else "ip"
    matches = _matching_rules(path, headers, kind, target)
    if operation == "block":
        if matches:
            return {"status": "already_present"}
        payload = {"mode": "block", "configuration": {"target": kind, "value": target}, "notes": _MARKER}
        rule = _call("POST", path, headers, json=payload).get("result")
        rule_id = _rule_id(rule)
        if not _is_matching_block(rule, kind, target):
            raise ResponseError("Cloudflare acknowledged a different access rule. Check the rules before retrying.")
        return {"status": "blocked", "rule_id": rule_id}
    managed = [row for row in matches if row.get("notes") == _MARKER]
    if not managed:
        if matches:
            raise ResponseError("This IP is blocked by an access rule outside this module's management.")
        return {"status": "already_absent"}
    if len(managed) != 1:
        raise ResponseError("Multiple managed rules match this address. Review the Cloudflare account.")
    rule_id = _rule_id(managed[0])
    removed = _call("DELETE", f"{path}/{rule_id}", headers).get("result")
    if _rule_id(removed) != rule_id:
        raise ResponseError("Cloudflare acknowledged a different rule removal. Check the account before retrying.")
    return {"status": "removed", "rule_id": rule_id, "other_block_rules": len(matches) - 1}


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
        return {"error": "Cloudflare request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Cloudflare request, configuration or response. Check the console before retrying."}


def introspection():
    return {"config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
