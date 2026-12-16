import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from misp_modules.lib import withsecure as ws
from misp_modules.lib.observation_times import observation_datetime

moduleconfig = ws.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["text", "uuid", "email", "email-src", "email-dst", "target-email"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "event", "incident", "device", "file", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "WithSecure Elements Security Event",
    "description": "Retrieve a security event by ID or recent events for a device UUID or email target.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "WithSecure Elements API read access"],
    "features": "Links security events to the reported device, file, URL, EDR incident or case when available.",
    "references": [
        "https://connect.withsecure.com/api-reference/elements/",
        "https://connect.withsecure.com/api-reference/security-events/",
    ],
    "input": "text, uuid, email, email-src, email-dst, target-email",
    "output": "Returns event, incident, device, file, url objects.",
}


EVENTS = "/security-events/v1/security-events"


def _events(client, kind, value):
    if kind == "text":
        if not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,127}", value):
            raise ValueError
        event = client.query(f"{EVENTS}/{value}")
        if event["id"] == value:
            yield event
        return

    if kind == "uuid":
        value = ws.identifier(value)
        groups = ["epp", "edr"]
    else:
        if len(value) > 320 or not re.fullmatch(r"[^@\s]+@[^@\s]+", value):
            raise ValueError
        groups = ["ecp"]
    end = datetime.now(timezone.utc)
    for event in client.items(
        EVENTS,
        form=True,
        targetId=value,
        engineGroup=groups,
        limit=100,
        persistenceTimestampStart=(end - timedelta(days=1)).isoformat(),
        persistenceTimestampEnd=end.isoformat(),
    ):
        target = (event.get("target") or {}).get("id")
        if not target and kind == "uuid":
            target = (event.get("device") or {}).get("id")
        if target and target.casefold() == value.casefold():
            yield event


def _milliseconds(value):
    if type(value) in (str, int) and re.fullmatch(r"[0-9]{1,15}", str(value)):
        return observation_datetime(int(value) / 1000)
    return None


def _incident(engine, details):
    incident_id = details["incidentId"]
    if engine == "cases":
        first = _milliseconds(details.get("activityFirst"))
        last = _milliseconds(details.get("activityLast"))
    else:
        first = _milliseconds(details.get("initialDetectionTimestamp"))
        last = None
    return ws.make_object(
        "incident",
        [
            ("name", details.get("title") or incident_id),
            ("criticality", details.get("caseSeverity") or details.get("risk")),
            ("investigation_status", details.get("status")),
            ("determination", details.get("closedAs") or details.get("resolution")),
        ],
        first,
        last,
        comment=f"WithSecure {engine} {incident_id}",
    )


def _observables(row, details, seen):
    device = row.get("device") or {}
    if device.get("name") or device.get("id"):
        yield ws.make_object("device", [("name", device.get("name")), ("alias", device.get("id"))], seen, seen)

    path = details.get("filePath") or details.get("path")
    fields = [("fullpath", path), ("filename", details.get("fileName"))]
    if re.fullmatch("[0-9a-fA-F]{40}", details.get("sha1") or ""):
        fields.append(("sha1", details["sha1"].lower()))
    if any(value for _, value in fields):
        yield ws.make_object("file", fields, seen, seen)

    url = details.get("url")
    if url:
        url = re.sub(r"^hxxp(s?://)", r"http\1", url, flags=re.I)
        parts = urlsplit(url)
        if parts.scheme in ("https", "http") and parts.hostname and parts.username is None:
            yield ws.make_object("url", [("url", url)], seen, seen)


def _normalize(row):
    # The Integrity Checker file modification example uses the legacy ALERT envelope.
    if row.get("type") == "ALERT" and "engine" not in row:
        data = row["source"]["content"]["data"]
        if data.get("alertType") == "integrity_protection.file_modified":
            return dict(
                row,
                engine="integrityChecker",
                action=data["alertData"]["action"],
                clientTimestamp=data.get("clientDate"),
                details={"alertType": data["alertType"], "filePath": data["alertData"].get("path")},
            )
    return row


def _lookup(client, kind, value):
    for row in _events(client, kind, value):
        row = _normalize(row)
        details = row.get("details") or {}
        engine = row["engine"]
        # Elements uses ISO 8601. Some engine payloads carry epoch milliseconds.
        timestamp = row.get("clientTimestamp")
        if isinstance(timestamp, str) and "T" in timestamp:
            seen = observation_datetime(timestamp)
        else:
            seen = _milliseconds(timestamp)
        if seen is None:
            seen = _milliseconds(details.get("clientTimestamp"))
        description = f"WithSecure {row['id']}"
        if row.get("severity"):
            description += f" (severity {row['severity']})"
        fields = [
            ("name", details.get("alertType") or row.get("description") or row["id"]),
            ("event_type", engine),
            ("status", row["action"]),
            ("description", description),
        ]
        event = ws.make_object("event", fields, seen, seen)
        if engine in ("edr", "cases") and details.get("incidentId"):
            incident = _incident(engine, details)
            event.add_reference(incident.uuid, "related-to")
            yield incident
        for obj in _observables(row, details, seen):
            event.add_reference(obj.uuid, "references")
            yield obj
        yield event


def handler(q=False):
    return ws.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
