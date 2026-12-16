"""Create or remove a MISP-managed single-hash prevent list in Jamf Protect."""

import json
import os
import re
from datetime import datetime, timezone
from threading import Lock
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "jamf_protect_prevent_list"
REFERENCE = "https://docs.jamf.com/jamf-protect/documentation/Jamf_Protect_API.html"
returns = "data"
moduleconfig = {
    "params": {
        "operation": {"type": "string", "description": "block_hash or unblock_hash"},
        "sha256": {"type": "string", "description": "Exact SHA-256 digest"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Jamf Protect Prevent List",
    "description": "Create or remove a MISP-managed single-hash prevent list in Jamf Protect.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Jamf Protect API credentials on the module server"],
    "references": [REFERENCE, "https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/JAMFProtect"],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _origin():
    value = os.getenv("JAMF_PROTECT_URL", "").strip().rstrip("/")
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
        raise ResponseError("Set JAMF_PROTECT_URL to the HTTPS API origin on the module server.")
    return value


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Jamf Protect Prevent List"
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


_MANAGED_DESCRIPTION = "Managed by MISP Jamf Protect Prevent List"
_UPDATE_LOCK = Lock()
_PAGE_LIMIT = 10
_FIND = """
query Lists($next: String) {
  listPreventLists(input: {next: $next, order: {direction: ASC, field: created}, pageSize: 100}) {
    items { id name description type list }
    pageInfo { next }
  }
}
"""
_CREATE = """
mutation Create($name: String!, $description: String!, $values: [String]!) {
  createPreventList(input: {name: $name, description: $description, type: FILEHASH, list: $values, tags: []}) {
    id name description type list
  }
}
"""
_DELETE = """
mutation Delete($id: ID!) {
  deletePreventList(id: $id) { id }
}
"""


def _plan(params):
    operation, value = params.get("operation"), params.get("sha256")
    if operation not in ("block_hash", "unblock_hash"):
        raise ResponseError("Choose block_hash or unblock_hash.")
    if not isinstance(value, str) or not re.fullmatch(r"[A-Fa-f0-9]{64}", value):
        raise ResponseError("Specify one SHA-256 hash for the Jamf Protect prevent list.")
    return operation, value.lower()


def _post(url, payload, headers=None):
    with requests.post(
        url, json=payload, headers=headers, timeout=(5, 15), allow_redirects=False, stream=True
    ) as response:
        if response.status_code != 200:
            raise ResponseError(
                f"Jamf Protect returned HTTP {response.status_code}. Check the console before retrying."
            )
        content = bytearray()
        for chunk in response.iter_content(chunk_size=32768):
            content.extend(chunk)
            if len(content) > 2 * 1024 * 1024:
                raise ResponseError("Jamf Protect returned a response larger than 2 MiB.")
    result = json.loads(content)
    if not isinstance(result, dict):
        raise ResponseError("Jamf Protect returned an invalid response.")
    return result


def _graph(origin, token, query, variables, field):
    payload = _post(origin + "/graphql", {"query": query, "variables": variables}, {"Authorization": token})
    if (
        payload.get("errors")
        or not isinstance(data := payload.get("data"), dict)
        or not isinstance(data.get(field), dict)
    ):
        raise ResponseError(
            "Jamf Protect did not acknowledge the GraphQL operation. Check the console before retrying."
        )
    return data[field]


def _match(origin, token, name):
    matches, cursors = [], set()
    cursor = None
    for _ in range(_PAGE_LIMIT):
        data = _graph(origin, token, _FIND, {"next": cursor}, "listPreventLists")
        rows, page = data.get("items"), data.get("pageInfo")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows) or not isinstance(page, dict):
            raise ResponseError("Jamf Protect returned an invalid list page.")
        matches.extend(row for row in rows if row.get("name") == name)
        if len(matches) > 1:
            raise ResponseError(
                "Multiple Jamf Protect prevent lists share the MISP name. Review the lists in Jamf Protect."
            )
        cursor = page.get("next")
        if cursor is None:
            return matches[0] if matches else None
        if not isinstance(cursor, str) or not cursor or len(cursor) > 8192 or cursor in cursors:
            raise ResponseError("Jamf Protect returned an invalid pagination cursor.")
        cursors.add(cursor)
    raise ResponseError("Jamf Protect prevent list lookup exceeded ten pages.")


def _managed_id(row, name, digest):
    if (
        row.get("name") != name
        or row.get("description") != _MANAGED_DESCRIPTION
        or row.get("type") != "FILEHASH"
        or row.get("list") != [digest]
        or not isinstance(identifier := row.get("id"), str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identifier)
    ):
        raise ResponseError("The matching Jamf Prevent List differs from the MISP-managed single-hash list.")
    return identifier


def _apply(operation, target):
    origin = _origin()
    token = _post(
        origin + "/token",
        {
            "client_id": _secret("JAMF_PROTECT_CLIENT_ID"),
            "password": _secret("JAMF_PROTECT_PASSWORD"),
        },
    ).get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,8192}", token):
        raise ResponseError("Jamf Protect did not return a usable access token.")
    name = f"MISP SHA256 {target}"
    with _UPDATE_LOCK:
        row = _match(origin, token, name)
        if row is not None:
            identifier = _managed_id(row, name, target)
            if operation == "block_hash":
                return {"status": "already_present", "prevent_list_id": identifier}
            removed = _graph(origin, token, _DELETE, {"id": identifier}, "deletePreventList")
            if removed.get("id") != identifier:
                raise ResponseError(
                    "Jamf Protect did not confirm the intended deletion. Check the console before retrying."
                )
            return {"status": "removed", "prevent_list_id": identifier}
        if operation == "unblock_hash":
            return {"status": "already_absent"}
        variables = {"name": name, "description": _MANAGED_DESCRIPTION, "values": [target]}
        created = _graph(origin, token, _CREATE, variables, "createPreventList")
        return {"status": "created", "prevent_list_id": _managed_id(created, name, target)}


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
        return {"error": "Jamf Protect request failed. Check the console for the outcome before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Jamf Protect request, configuration or response. Check the console before retrying."}


def introspection():
    return {"topics": ["Blocklists and reputation", "Endpoint security"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
