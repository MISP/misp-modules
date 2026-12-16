import json
import os
import re
from urllib.parse import urlsplit
from uuid import UUID

import requests

returns = "data"
moduleconfig = {
    "params": {
        "project_id": {"type": "string", "description": "Numeric Redmine project ID"},
        "tracker_id": {"type": "string", "description": "Optional numeric Redmine tracker ID"},
        "dry_run": {"type": "string", "description": "true previews; false creates an issue", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Redmine Issue Create",
    "description": "Create a Redmine issue from the selected MISP event.",
    "module-type": ["action"],
    "logo": "",
    "requirements": ["requests", "A Redmine API key with issue creation permission in the selected project"],
    "features": (
        "Uses the server-configured REDMINE_URL and REDMINE_API_KEY. Sends the event title and UUID to the configured "
        "project and returns the issue ID. The default dry run previews the issue payload locally."
    ),
    "references": ["https://www.redmine.org/projects/redmine/wiki/Rest_Issues#Creating-an-issue"],
    "input": "One MISP event with UUID and title in workflow data.",
    "output": "Planned Redmine issue payload or an acknowledged issue ID and link.",
}


class RedmineError(ValueError):
    pass


def _positive_id(value, label):
    if not re.fullmatch(r"[1-9][0-9]{0,15}", str(value)):
        raise RedmineError(f"{label} must be a positive numeric ID.")
    return int(value)


def _plan(data, params):
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    event = data.get("Event", data) if isinstance(data, dict) else None
    if not isinstance(event, dict) or not isinstance(event.get("info"), str) or not event["info"].strip():
        raise RedmineError("Select one MISP event with a title and UUID.")
    event_uuid = str(UUID(event["uuid"]))
    title = " ".join(event["info"].split())
    issue = {
        "project_id": _positive_id(params.get("project_id"), "project_id"),
        "subject": (f"MISP event {event_uuid} {title}")[:255],
        "description": f"MISP event UUID: {event_uuid}",
    }
    if params.get("tracker_id") not in (None, ""):
        issue["tracker_id"] = _positive_id(params["tracker_id"], "tracker_id")
    dry_run = params.get("dry_run")
    dry_run = "true" if dry_run in (None, "") else str(dry_run).strip().lower()
    if dry_run not in ("true", "false"):
        raise RedmineError("dry_run must be true or false.")
    return event_uuid, {"issue": issue}, dry_run == "true"


def _create(payload):
    base = os.environ.get("REDMINE_URL", "").strip().rstrip("/")
    parsed = urlsplit(base)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
    ):
        raise RedmineError("Set REDMINE_URL to the HTTPS instance root on the module server.")
    key = os.environ.get("REDMINE_API_KEY", "").strip()
    if not re.fullmatch(r"[!-~]+", key):
        raise RedmineError("Set REDMINE_API_KEY on the module server.")
    response = requests.post(
        f"{base}/issues.json",
        json=payload,
        headers={"X-Redmine-API-Key": key, "Accept": "application/json"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    if response.status_code != 201:
        raise RedmineError(f"Redmine returned HTTP {response.status_code} while creating an issue.")
    data = response.json()
    issue = data.get("issue") if isinstance(data, dict) else None
    if not isinstance(issue, dict) or type(issue.get("id")) is not int or issue["id"] < 1:
        raise RedmineError("Redmine did not return an issue ID. Check the project before retrying.")
    return issue["id"], f"{base}/issues/{issue['id']}"


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        if not isinstance(request, dict) or not isinstance(request.get("params", {}), dict):
            raise RedmineError("Invalid Redmine workflow request.")
        event_uuid, payload, dry_run = _plan(request.get("data"), request.get("params", {}))
        if dry_run:
            return {
                "result_key": "redmine_issue_create",
                "data": {"dry_run": True, "event_uuid": event_uuid, "payload": payload},
            }
        issue_id, url = _create(payload)
        return {
            "result_key": "redmine_issue_create",
            "data": {
                "dry_run": False,
                "event_uuid": event_uuid,
                "issue_id": issue_id,
                "issue_url": url,
            },
        }
    except RedmineError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Redmine request failed or returned invalid JSON. Check the project before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Redmine workflow request, configuration or response."}


def introspection():
    return {"topics": ["Automation and workflows", "Case management"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
