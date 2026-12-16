"""Add a hostname to a Cisco Umbrella block list or remove a MISP-managed entry."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

import requests
from publicsuffixlist import PublicSuffixList
from pymisp import MISPObject

from misp_modules.lib.network_acl import _hostname
from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "cisco_umbrella_enforcement"
REFERENCE = "https://developer.cisco.com/docs/cloud-security/umbrella-api-authentication/"
returns = "data"
moduleconfig = {
    "params": {
        "operation": {"type": "string", "description": "block or unblock"},
        "value": {"type": "string", "description": "Domain, hostname or HTTP(S) URL"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Cisco Umbrella Destination Enforcement",
    "description": "Add a hostname to a Cisco Umbrella block list or remove a MISP-managed entry.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Cisco Umbrella API credentials on the module server"],
    "references": [REFERENCE, "https://github.com/fortinet-fortisoar/connector-cisco-umbrella-enforcement"],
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
    obj.comment = "Cisco Umbrella Destination Enforcement"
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


_API = "https://api.umbrella.com"
_POLICIES = "/policies/v2/destinationlists"
_MARKER = "MISP event "
_PSL = PublicSuffixList()


def _plan(params):
    operation, value = params.get("operation"), params.get("value")
    if operation not in ("block", "unblock"):
        raise ResponseError("Choose block or unblock.")
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 2048
        or any(ord(c) <= 32 or ord(c) == 127 for c in value)
    ):
        raise ResponseError("Specify one domain, hostname or HTTP(S) URL.")
    if "://" in value:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
            raise ResponseError("Specify a valid HTTP(S) URL without user information.")
        value = parsed.hostname
    host = _hostname(value)
    if not _PSL.privatesuffix(host):
        raise ResponseError("Specify a hostname below a public suffix.")
    return operation, host


def _request(method, endpoint, *, expected=(200,), **options):
    response = requests.request(method, _API + endpoint, timeout=(4, 12), allow_redirects=False, **options)
    if response.status_code not in expected:
        raise ResponseError(
            f"Cisco Umbrella returned HTTP {response.status_code}. Check the destination list before retrying."
        )
    if response.status_code == 204:
        return {}
    result = response.json()
    if not isinstance(result, dict) or result.get("errors") or result.get("error"):
        raise ResponseError("Cisco Umbrella returned an invalid response.")
    return result


def _destination_rows(path, headers, target):
    matches = []
    for number in range(1, 11):
        body = _request("GET", path, headers=headers, params={"page": number, "limit": 100})
        rows = body.get("data")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ResponseError("Cisco Umbrella returned an invalid destination page.")
        matches.extend(
            row
            for row in rows
            if isinstance(row.get("destination"), str) and row["destination"].lower().removesuffix(".") == target
        )
        meta = body.get("meta") or {}
        total = meta.get("total")
        if (type(total) is int and number * 100 >= total) or not rows or (total is None and len(rows) < 100):
            return matches
    raise ResponseError("Cisco Umbrella destination lookup exceeded ten pages.")


def _apply(operation, target, event_uuid):
    list_id = os.getenv("CISCO_UMBRELLA_BLOCK_LIST_ID", "")
    if not re.fullmatch(r"[1-9][0-9]{0,15}", list_id):
        raise ResponseError("Set CISCO_UMBRELLA_BLOCK_LIST_ID to a block destination list ID.")
    auth = (_secret("CISCO_UMBRELLA_ENFORCEMENT_KEY"), _secret("CISCO_UMBRELLA_ENFORCEMENT_SECRET"))
    if ":" in auth[0]:
        raise ResponseError("Configure a valid Cisco Umbrella API key.")
    token = _request("POST", "/auth/v2/token", auth=auth, data={"grant_type": "client_credentials"}).get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,8192}", token):
        raise ResponseError("Cisco Umbrella did not provide an access token.")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    path = f"{_POLICIES}/{list_id}"
    listing = _request("GET", path, headers=headers).get("data")
    if not isinstance(listing, dict) or str(listing.get("id")) != list_id or listing.get("access") != "block":
        raise ResponseError("Cisco Umbrella did not identify the configured block destination list.")
    path += "/destinations"
    matches = _destination_rows(path, headers, target)
    if operation == "block":
        if matches:
            return {"status": "already_present", "list_id": list_id}
        _request(
            "POST",
            path,
            headers=headers,
            expected=(200, 201),
            json=[{"destination": target, "comment": _MARKER + event_uuid}],
        )
        if not _destination_rows(path, headers, target):
            raise ResponseError("Cisco Umbrella did not confirm the destination. Check the list before retrying.")
        return {"status": "blocked", "list_id": list_id}
    if not matches:
        return {"status": "already_absent", "list_id": list_id}
    managed = [row for row in matches if isinstance(row.get("comment"), str) and row["comment"].startswith(_MARKER)]
    if len(matches) != 1 or len(managed) != 1:
        raise ResponseError("Cisco Umbrella has a matching destination outside the module's unique managed entry.")
    destination_id = managed[0].get("id")
    if not re.fullmatch(r"[1-9][0-9]{0,15}", str(destination_id)):
        raise ResponseError("Cisco Umbrella did not identify the managed destination.")
    _request("DELETE", path + "/remove", headers=headers, expected=(200, 204), json=[int(destination_id)])
    if _destination_rows(path, headers, target):
        raise ResponseError("Cisco Umbrella did not confirm removal. Check the list before retrying.")
    return {"status": "removed", "list_id": list_id}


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
        return {"error": "Cisco Umbrella request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {
            "error": "Invalid Cisco Umbrella request, configuration or response. Check the console before retrying."
        }


def introspection():
    return {
        "topics": ["Blocklists and reputation", "Domains and WHOIS", "Firewalls and access control"],
        "config": moduleconfig,
    }


def version():
    return dict(moduleinfo, config=moduleconfig)
