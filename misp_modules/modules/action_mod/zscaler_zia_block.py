"""Stage one incremental ZIA ATP denylist or custom block-category change using OneAPI."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

import requests
from publicsuffixlist import PublicSuffixList
from pymisp import MISPObject

from misp_modules.lib.network_acl import _hostname, boolean
from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "zscaler_zia_block"
REFERENCE = "https://help.zscaler.com/oneapi"
returns = "data"
moduleconfig = {
    "params": {
        "operation": {"type": "string", "description": "block, unblock, add_to_category or remove_from_category"},
        "value": {"type": "string", "description": "Domain, hostname or HTTP(S) URL"},
        "include_subdomains": {
            "type": "string",
            "description": "Include subdomains of an exact registered domain",
            "value": "false",
        },
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Zscaler ZIA Block List Update",
    "description": "Stage one incremental ZIA ATP denylist or custom block-category change using OneAPI.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Zscaler ZIA API credentials on the module server"],
    "references": [REFERENCE, "https://github.com/zscaler/zscaler-sdk-python/tree/master/zscaler/zia"],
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
    obj.comment = "Zscaler ZIA Block List Update"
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


_API = "https://api.zsapi.net/zia/api/v1"
_PSL = PublicSuffixList()


def _plan(params):
    operation, value = params.get("operation"), params.get("value")
    if operation not in ("block", "unblock", "add_to_category", "remove_from_category"):
        raise ResponseError("Choose block, unblock, add_to_category or remove_from_category.")
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 2048
        or any(ord(c) <= 32 or ord(c) == 127 for c in value)
    ):
        raise ResponseError("Specify a domain, hostname or HTTP(S) URL.")
    parsed = urlsplit(value) if "://" in value else None
    if parsed is not None and (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.fragment
        or parsed.port == 0
    ):
        raise ResponseError("Specify a valid HTTP(S) URL without user information or a fragment.")
    host = _hostname(parsed.hostname if parsed else value)
    registered = _PSL.privatesuffix(host)
    if not registered:
        raise ResponseError("Specify a hostname below a public suffix.")
    subdomains = boolean(params.get("include_subdomains"), "include_subdomains")
    if subdomains:
        if host != registered or parsed is not None:
            raise ResponseError("Select the exact registered domain to include its subdomains.")
        return operation, "." + host
    if parsed is not None:
        if parsed.port is not None:
            host += f":{parsed.port}"
        host += parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return operation, host


def _call(method, url, *, expected=(200,), **options):
    response = requests.request(method, url, timeout=(4, 12), allow_redirects=False, **options)
    if response.status_code not in expected:
        raise ResponseError(f"Zscaler ZIA returned HTTP {response.status_code}. Check pending changes before retrying.")
    if response.status_code == 204 or not response.content:
        return {}
    result = response.json()
    if not isinstance(result, dict) or result.get("errors") or result.get("error"):
        raise ResponseError("Zscaler ZIA returned an invalid response. Check pending changes before retrying.")
    return result


def _apply(operation, target):
    tenant = os.getenv("ZSCALER_ZIA_VANITY_DOMAIN", "")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", tenant):
        raise ResponseError("Set ZSCALER_ZIA_VANITY_DOMAIN to the organization's ZIdentity subdomain.")
    token = _call(
        "POST",
        f"https://{tenant}.zslogin.net/oauth2/v1/token",
        data={
            "grant_type": "client_credentials",
            "client_id": _secret("ZSCALER_ZIA_CLIENT_ID"),
            "client_secret": _secret("ZSCALER_ZIA_CLIENT_SECRET"),
            "audience": "https://api.zscaler.com",
        },
    ).get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,8192}", token):
        raise ResponseError("ZIdentity did not return an access token.")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    add = operation in ("block", "add_to_category")
    action = "ADD_TO_LIST" if add else "REMOVE_FROM_LIST"
    if operation in ("block", "unblock"):
        endpoint = _API + "/security/advanced"
        current = _call("GET", endpoint, headers=headers)
        field, method, url = "blacklistUrls", "POST", endpoint + "/blacklistUrls"
        payload = {field: [target]}
    else:
        category = os.getenv("ZSCALER_ZIA_BLOCK_CATEGORY_ID", "")
        if not re.fullmatch(r"CUSTOM_[0-9]{1,6}", category):
            raise ResponseError("Set ZSCALER_ZIA_BLOCK_CATEGORY_ID to a custom block category ID.")
        url = _API + f"/urlCategories/{category}"
        current = _call("GET", url, headers=headers)
        if current.get("id") != category or not isinstance(name := current.get("configuredName"), str) or not name:
            raise ResponseError("Zscaler ZIA did not identify the configured custom category.")
        field, method = "urls", "PUT"
        payload = {field: [target], "configuredName": name}
    values = current.get(field)
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise ResponseError("Zscaler ZIA did not return the configured list entries.")
    present = target in values
    if present == add:
        return {"status": "already_present" if present else "already_absent"}
    _call(method, url, expected=(200, 204), headers=headers, params={"action": action}, json=payload)
    return {"status": "staged_for_activation"}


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
        return {"error": "Zscaler ZIA request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Zscaler ZIA request, configuration or response. Check the console before retrying."}


def introspection():
    return {"topics": ["Blocklists and reputation", "Firewalls and access control"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
