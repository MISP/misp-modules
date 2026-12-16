import json
import os
import re
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

REFERENCE = "https://docs.bestpractical.com/rt/5.0.7/RT/REST2.html#Creating-Tickets"
RESULT = "request_tracker_ticket"
returns = "data"
moduleconfig = {
    "params": {
        "queue_id": {"type": "string", "description": "Numeric Request Tracker queue ID"},
        "dry_run": {"type": "string", "description": "true previews; false finds or creates a ticket", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Request Tracker Ticket",
    "description": "Find or create a Request Tracker ticket for the selected MISP event.",
    "module-type": ["action"],
    "requirements": ["requests", "pymisp", "Request Tracker with REST2 and an API token"],
    "references": [REFERENCE],
    "features": (
        "Uses the administrator-set REQUEST_TRACKER_URL and REQUEST_TRACKER_TOKEN. Preview is local by default. "
        "Live runs reuse a ticket with the same event UUID in the selected queue, or create one ticket."
    ),
    "input": "A selected MISP event and a Request Tracker queue ID.",
    "output": "A planned ticket payload or an annotation describing the confirmed ticket.",
}


class TicketError(ValueError):
    pass


def _positive_id(value):
    if re.fullmatch(r"[1-9][0-9]{0,15}", str(value)):
        return int(value)
    raise TicketError("A positive numeric queue or ticket ID is required.")


def _plan(request):
    if not isinstance(request, dict) or not isinstance(params := request.get("params", {}), dict):
        raise TicketError("Invalid Request Tracker workflow parameters.")
    data = request.get("data")
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    event = data.get("Event", data) if isinstance(data, dict) else None
    if not isinstance(event, dict) or not isinstance(title := event.get("info"), str) or not title.strip():
        raise TicketError("Select exactly one MISP event with a title and UUID.")
    if event.get("deleted") in (True, "1", "true"):
        raise TicketError("The MISP event must be active.")
    event_uuid = str(UUID(event["uuid"]))
    queue = _positive_id(params.get("queue_id"))
    mode = params.get("dry_run")
    mode = "true" if mode in (None, "") else str(mode).strip().lower()
    if mode not in ("true", "false"):
        raise TicketError("dry_run must be true or false.")
    payload = {
        "Queue": queue,
        "Subject": f"MISP event {event_uuid}",
        "Content": f"MISP event: {event_uuid}\nTitle: {' '.join(title.split())[:1024]}",
        "ContentType": "text/plain",
    }
    return event, event_uuid, mode == "true", payload


def _connection():
    base = os.environ.get("REQUEST_TRACKER_URL", "").strip().rstrip("/")
    parsed = urlsplit(base)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.port == 0
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or any(ord(char) <= 32 or ord(char) == 127 or char in "<>\\" for char in base)
    ):
        raise TicketError("Set REQUEST_TRACKER_URL to the HTTPS instance root on the module server.")
    token = os.environ.get("REQUEST_TRACKER_TOKEN", "").strip()
    if not re.fullmatch(r"[!-~]+", token):
        raise TicketError("Set REQUEST_TRACKER_TOKEN on the module server.")
    return base, {"Accept": "application/json", "Authorization": f"token {token}"}


def _lookup_or_create(payload):
    base, headers = _connection()
    root = f"{base}/REST/2.0"
    query = f"Queue = {payload['Queue']} AND Subject = '{payload['Subject']}'"
    response = requests.get(
        f"{root}/tickets",
        params={"query": query, "per_page": 2},
        headers=headers,
        timeout=(5, 20),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise TicketError(f"Request Tracker ticket search returned HTTP {response.status_code}.")
    data = response.json()
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise TicketError("Request Tracker returned an invalid ticket search result.")
    if len(items) > 1:
        raise TicketError("More than one ticket already exists for this event in the queue.")
    if items:
        ticket = items[0]
        created = False
    else:
        response = requests.post(
            f"{root}/ticket", json=payload, headers=headers, timeout=(5, 20), allow_redirects=False
        )
        if response.status_code != 201:
            raise TicketError(f"Request Tracker ticket creation returned HTTP {response.status_code}.")
        ticket = response.json()
        created = True
    if not isinstance(ticket, dict) or ticket.get("type") != "ticket":
        raise TicketError("Request Tracker did not confirm a ticket ID. Check the queue before retrying.")
    ticket_id = _positive_id(ticket.get("id"))
    return ticket_id, f"{base}/Ticket/Display.html?id={ticket_id}", created


def handler(q=False):
    if q is False:
        return False
    try:
        event, event_uuid, dry_run, payload = _plan(json.loads(q))
        data = {"dry_run": dry_run, "event_uuid": event_uuid}
        if dry_run:
            data["payload"] = payload
        else:
            ticket_id, url, created = _lookup_or_create(payload)
            obj = MISPObject("annotation")
            obj.comment = "Request Tracker ticket"
            obj.add_attribute("ref", value=url, to_ids=False)
            obj.add_attribute("text", value=f"Ticket {ticket_id} for MISP event {event_uuid}", to_ids=False)
            set_observation_window(obj, event.get("first_seen"), event.get("last_seen"))
            data.update(ticket_id=ticket_id, ticket_url=url, created=created, Object=[json.loads(obj.to_json())])
        return {"result_key": RESULT, "data": data}
    except TicketError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Request Tracker request failed or returned invalid JSON. Check the queue before retrying."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Request Tracker request, configuration or response."}


def introspection():
    return {"topics": ["Automation and workflows", "Case management"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
