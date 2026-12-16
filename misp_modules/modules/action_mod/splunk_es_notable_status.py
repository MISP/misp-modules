import json
import os
import re
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

REFERENCE = (
    "https://help.splunk.com/en/splunk-enterprise-security-7/api-reference/7.3/"
    "notable-event-endpoints/notable-event-api-reference"
)
RULE_UID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}@@notable@@[0-9A-Fa-f]{32}")
RESULT_KEY = "splunk_es_notable_status"
returns = "data"
moduleconfig = {
    "params": {
        "rule_uids": {"type": "string", "description": "One or more exact Splunk ES ruleUIDs separated by commas"},
        "status_id": {"type": "string", "description": "Numeric ID from the Splunk ES reviewstatuses.conf"},
        "new_owner": {"type": "string", "description": "Optional Splunk username for explicit reassignment"},
        "dry_run": {"type": "string", "description": "true previews; false updates selected notables", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Splunk ES Notable Status",
    "description": "Set the Incident Review status of explicitly identified Splunk ES notable events.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Splunk Enterprise Security with edit_notable_events access"],
    "features": (
        "Preview by default. Change the status of explicitly supplied notable IDs and optionally set their owner. "
        "Add a MISP event UUID to the Splunk audit comment and report independent per-notable results."
    ),
    "references": [REFERENCE],
    "input": "A selected MISP event, Splunk notable ruleUIDs and the desired status ID.",
    "output": "A local preview, or per-notable confirmation and annotation objects in workflow data.",
}


class NotableError(ValueError):
    pass


def _plan(q):
    request = json.loads(q)
    if not isinstance(request, dict) or not isinstance(params := request.get("params", {}), dict):
        raise NotableError("The workflow request and params must be objects.")
    values = params.get("rule_uids")
    if not isinstance(values, str) or not values.strip() or len(values) > 2048:
        raise NotableError("Specify up to 20 comma-separated Splunk ES ruleUIDs.")
    eligible = {}
    for value in values.split(","):
        uid = value.strip()
        if not RULE_UID.fullmatch(uid):
            raise NotableError("Each ruleUID must have the Splunk UUID@@notable@@hash format.")
        eligible.setdefault(uid.lower(), uid)
    if len(eligible) > 20:
        raise NotableError("Specify up to 20 unique Splunk ruleUIDs.")
    status = str(params.get("status_id"))
    if not re.fullmatch(r"[0-9]{1,9}", status):
        raise NotableError("Specify a numeric Splunk status_id.")
    mode = params.get("dry_run")
    mode = "true" if mode in (None, "") else str(mode).strip().lower()
    if mode not in ("true", "false"):
        raise NotableError("dry_run must be true or false.")
    data = request.get("data")
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    event = data.get("Event", data) if isinstance(data, dict) else None
    if not isinstance(event, dict) or event.get("deleted") in (True, "1", "true"):
        raise NotableError("Select exactly one active MISP event.")
    event_uuid = str(UUID(event["uuid"]))
    change = {"status": status, "comment": f"MISP event {event_uuid} set Incident Review status to {status}."}
    owner = params.get("new_owner")
    if owner not in (None, ""):
        if not isinstance(owner, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}", owner):
            raise NotableError("new_owner must be a valid Splunk username.")
        change["newOwner"] = owner
    return event_uuid, list(eligible.values()), change, mode == "true"


def _target():
    base = os.environ.get("MISP_SPLUNK_ES_URL", "").strip().rstrip("/")
    url = urlsplit(base)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.port == 0
        or url.username is not None
        or url.path
        or url.query
        or url.fragment
        or any(ord(char) <= 32 or ord(char) == 127 or char in "<>\\" for char in base)
    ):
        raise NotableError("Set MISP_SPLUNK_ES_URL to the HTTPS management origin on the module server.")
    headers = {"Accept": "application/json"}
    token = os.environ.get("MISP_SPLUNK_ES_TOKEN")
    if token:
        if not re.fullmatch(r"[!-~]{1,8192}", token):
            raise NotableError("MISP_SPLUNK_ES_TOKEN must be a valid Splunk bearer token.")
        headers["Authorization"] = f"Bearer {token}"
        auth = None
    else:
        username, password = (os.environ.get(name) for name in ("MISP_SPLUNK_ES_USERNAME", "MISP_SPLUNK_ES_PASSWORD"))
        if not username or not password:
            raise NotableError(
                "Configure a Splunk bearer token or a Splunk username and password on the module server."
            )
        auth = (username, password)
    return f"{base}/services/notable_update", headers, auth


def _update(endpoint, headers, auth, uid, change):
    try:
        response = requests.post(
            endpoint,
            headers=headers,
            auth=auth,
            params={"output_mode": "json"},
            data={"ruleUIDs": uid, **change},
            timeout=(3, 10),
            allow_redirects=False,
        )
        if response.status_code != 200:
            return f"Splunk returned HTTP {response.status_code}."
        data = response.json()
        if (
            not isinstance(data, dict)
            or data.get("success") is not True
            or type(data.get("success_count")) is not int
            or data["success_count"] != 1
            or data.get("failure_count") != 0
        ):
            return "Splunk did not confirm the requested notable event update."
    except (requests.RequestException, ValueError):
        return "The Splunk response could not be confirmed. Review the notable before retrying."
    return None


def _annotation(event_uuid, uid, status):
    obj = MISPObject("annotation")
    obj.comment = "Splunk ES notable status"
    obj.add_attribute("ref", value=REFERENCE, to_ids=False)
    obj.add_attribute(
        "text",
        value=f"Splunk notable {uid} set to status {status} from MISP event {event_uuid}.",
        to_ids=False,
        disable_correlation=True,
    )
    return json.loads(obj.to_json())


def handler(q=False):
    if q is False:
        return False
    try:
        event_uuid, ids, change, dry_run = _plan(q)
        data = {"dry_run": dry_run, "event_uuid": event_uuid}
        if dry_run:
            data.update(rule_uids=ids, change=change)
        else:
            endpoint, headers, auth = _target()
            updated, failed, objects = [], [], []
            for uid in ids:
                error = _update(endpoint, headers, auth, uid, change)
                if error:
                    failed.append({"rule_uid": uid, "error": error})
                else:
                    updated.append(uid)
                    objects.append(_annotation(event_uuid, uid, change["status"]))
            data.update(updated=updated, failed=failed, Object=objects)
        return {"result_key": RESULT_KEY, "data": data}
    except NotableError as exc:
        return {"error": str(exc)}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid Splunk notable status request or configuration."}


def introspection():
    return {"topics": ["Alerts and incidents", "Automation and workflows"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
