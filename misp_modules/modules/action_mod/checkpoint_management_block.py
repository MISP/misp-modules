"""Add or remove one IP host in a configured Check Point Management group."""

import json
import os
import re
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "checkpoint_management_block"
REFERENCE = "https://sc1.checkpoint.com/documents/latest/APIs/index.html"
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
    "name": "Check Point Management Block Group",
    "description": "Add or remove one IP host in a configured Check Point Management group.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Check Point API credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _origin():
    value = os.getenv("CHECKPOINT_MANAGEMENT_URL", "").strip().rstrip("/")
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
        raise ResponseError("Set CHECKPOINT_MANAGEMENT_URL to the HTTPS API origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Check Point Management Block Group"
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


_NOT_FOUND = "generic_err_object_not_found"


def _plan(params):
    operation = params.get("operation")
    value = params.get("value")
    if operation not in ("block", "unblock"):
        raise ResponseError("Choose block or unblock.")
    if not isinstance(value, str) or "%" in value:
        raise ResponseError("Specify one IPv4 or IPv6 address.")
    address = ip_address(value.strip())
    if address.is_unspecified or address.is_multicast:
        raise ResponseError("Specify a unicast host IP address.")
    return operation, str(address)


def _command(origin, command, payload, sid=None, missing_ok=False):
    headers = {"Accept": "application/json"}
    if sid is not None:
        headers["X-chkp-sid"] = sid
    response = requests.post(
        f"{origin}/web_api/{command}",
        json=payload,
        headers=headers,
        timeout=(4, 12),
        allow_redirects=False,
    )
    if response.status_code not in (200, 400, 404) or (response.status_code != 200 and not missing_ok):
        raise ResponseError(f"Check Point {command} returned HTTP {response.status_code}.")
    data = response.json()
    if not isinstance(data, dict):
        raise ResponseError(f"Check Point {command} returned an invalid response.")
    if response.status_code in (400, 404) and missing_ok and data.get("code") == _NOT_FOUND:
        return None
    if response.status_code != 200 or data.get("code"):
        raise ResponseError(f"Check Point {command} did not acknowledge the request.")
    return data


def _id(data, field):
    value = data.get(field)
    if not isinstance(value, str) or not re.fullmatch(r"[A-Fa-f0-9-]{36}", value):
        raise ResponseError(f"Check Point returned an invalid {field}.")
    return str(UUID(value))


def _apply(operation, target, event_uuid):
    origin = _origin()
    group_id = str(UUID(os.getenv("CHECKPOINT_MANAGEMENT_GROUP_UID", "")))
    ip = ip_address(target)
    exclusions = os.getenv("CHECKPOINT_MANAGEMENT_EXCLUDED_NETWORKS", "")
    if operation == "block" and any(ip in ip_network(net.strip()) for net in exclusions.split(",") if net.strip()):
        raise ResponseError("The IP is in a server-configured exclusion network.")
    name = f"misp-ip{ip.version}-{ip.packed.hex()}"
    address_field = "ipv4-address" if ip.version == 4 else "ipv6-address"
    login = _command(origin, "login", {"api-key": _secret("CHECKPOINT_MANAGEMENT_API_KEY")})
    sid = login.get("sid")
    if not isinstance(sid, str) or not re.fullmatch(r"[!-~]{1,2048}", sid):
        raise ResponseError("Check Point did not issue a session ID.")
    group_request = {"uid": group_id, "details-level": "standard"}
    cleanup = False
    try:
        group = _command(origin, "show-group", group_request, sid)
        members = group.get("members")
        if (
            _id(group, "uid") != group_id
            or not isinstance(members, list)
            or not all(isinstance(row, dict) for row in members)
        ):
            raise ResponseError("Check Point did not return the configured group's direct members.")
        host = _command(origin, "show-host", {"name": name}, sid, missing_ok=True)
        if host is None:
            if operation == "unblock":
                return {"status": "already_absent", "group_uid": group_id}
            cleanup = True
            host = _command(
                origin,
                "add-host",
                {
                    "name": name,
                    address_field: target,
                    "comments": f"MISP {event_uuid}",
                },
                sid,
            )
        host_id = _id(host, "uid")
        if host.get("name") != name or ip_address(host.get(address_field)) != ip:
            raise ResponseError("The named Check Point host does not match the selected IP address.")
        present = any(member.get("uid") == host_id for member in members)
        if present == (operation == "block"):
            return {"status": "already_present" if present else "already_absent", "group_uid": group_id}
        cleanup = True
        delta = "add" if operation == "block" else "remove"
        changed = _command(origin, "set-group", {"uid": group_id, "members": {delta: [host_id]}}, sid)
        if _id(changed, "uid") != group_id:
            raise ResponseError("Check Point acknowledged a different group. Review the management session.")
        task = _command(origin, "publish", {}, sid)
        cleanup = False
        task_id = _id(task, "task-id")
        return {"status": "publish_requested", "task_id": task_id, "group_uid": group_id}
    finally:
        try:
            if cleanup:
                _command(origin, "discard", {}, sid)
        except (ResponseError, requests.RequestException, ValueError):
            pass
        try:
            _command(origin, "logout", {}, sid)
        except (ResponseError, requests.RequestException, ValueError):
            pass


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
        return {"error": "Check Point request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Check Point request, configuration or response. Check the console before retrying."}


def introspection():
    return {"config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
