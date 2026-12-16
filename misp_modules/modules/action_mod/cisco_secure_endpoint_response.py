"""Manage connector isolation, configured group assignment and simple custom detections."""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "cisco_secure_endpoint_response"
REFERENCE = "https://developer.cisco.com/docs/secure-endpoint/"
returns = "data"
moduleconfig = {
    "params": {
        "operation": {
            "type": "string",
            "description": "isolate, release, status, move_group, block_hash or unblock_hash",
        },
        "target": {"type": "string", "description": "Connector GUID or SHA-256 for a hash operation"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Cisco Secure Endpoint Response",
    "description": "Manage connector isolation, configured group assignment and simple custom detections.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Cisco Secure Endpoint API credentials on the module server"],
    "references": [REFERENCE, "https://github.com/CiscoSecurity/amp-01-isolation"],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _origin():
    value = os.getenv("CISCO_SECURE_ENDPOINT_URL", "https://api.amp.cisco.com").strip().rstrip("/")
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
        raise ResponseError("Set CISCO_SECURE_ENDPOINT_URL to the HTTPS API origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Cisco Secure Endpoint Response"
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


_OPERATIONS = {
    "isolate": "PUT",
    "release": "DELETE",
    "status": "GET",
    "move_group": "PATCH",
    "block_hash": "POST",
    "unblock_hash": "DELETE",
}
_HASH_ACTIONS = ("block_hash", "unblock_hash")


def _guid(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", value):
        raise ResponseError(f"Specify a valid Cisco Secure Endpoint {label} GUID.")
    return value.lower()


def _plan(params):
    operation = params.get("operation")
    if not isinstance(operation, str) or operation not in _OPERATIONS:
        raise ResponseError("Choose isolate, release, status, move_group, block_hash or unblock_hash.")
    target = params.get("target")
    if operation in _HASH_ACTIONS:
        if not isinstance(target, str) or not re.fullmatch(r"[A-Fa-f0-9]{64}", target):
            raise ResponseError("Specify one SHA-256 hash for a Simple Custom Detection change.")
        return operation, target.lower()
    return operation, _guid(target, "connector")


def _apply(operation, target, event_uuid):
    origin = _origin()
    auth = (_secret("CISCO_SECURE_ENDPOINT_CLIENT_ID"), _secret("CISCO_SECURE_ENDPOINT_API_KEY"))
    if ":" in auth[0]:
        raise ResponseError("Set a valid Cisco Secure Endpoint client ID.")
    body = None
    if operation in _HASH_ACTIONS:
        list_id = _guid(os.getenv("CISCO_SECURE_ENDPOINT_SCD_GUID"), "server-configured detection list")
        path = f"/v1/file_lists/{list_id}/files/{target}"
        if operation == "block_hash":
            body = {"description": f"MISP event {event_uuid}"}
    elif operation == "move_group":
        path = f"/v1/computers/{target}"
        body = {
            "group_guid": _guid(os.getenv("CISCO_SECURE_ENDPOINT_GROUP_GUID"), "server-configured destination group")
        }
    else:
        path = f"/v1/computers/{target}/isolation"
    response = requests.request(
        _OPERATIONS[operation],
        origin + path,
        auth=auth,
        headers={"Accept": "application/json"},
        json=body,
        timeout=(5, 15),
        allow_redirects=False,
    )
    expected = {"move_group": (202,), "block_hash": (201,)}.get(operation, (200,))
    if response.status_code not in expected:
        raise ResponseError(
            f"Cisco Secure Endpoint returned HTTP {response.status_code}. Check the console before retrying."
        )
    if operation in ("isolate", "release", "status"):
        data = response.json()
        if (
            not isinstance(data, dict)
            or not isinstance(isolation := data.get("data"), dict)
            or not isinstance(state := isolation.get("status"), str)
            or not re.fullmatch(r"[a-z_]{1,48}", state)
        ):
            raise ResponseError(
                "Cisco Secure Endpoint did not report an isolation status. Check the console before retrying."
            )
        if operation != "status" and isolation.get("available") is False:
            raise ResponseError("Cisco Secure Endpoint reported isolation is unavailable for this connector.")
        return {"status": "observed" if operation == "status" else "requested", "isolation_status": state}
    return {"status": "requested" if operation == "move_group" else "acknowledged"}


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
        return {"error": "Cisco Secure Endpoint request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {
            "error": (
                "Invalid Cisco Secure Endpoint request, configuration or response. Check the console before retrying."
            )
        }


def introspection():
    return {"topics": ["Endpoint security"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
