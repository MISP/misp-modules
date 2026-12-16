from misp_modules.lib import sophos
from misp_modules.lib.observation_times import observation_datetime

moduleconfig = sophos.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["uuid", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "attack-pattern", "edr-report", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sophos Fusion Detection",
    "description": "Retrieve a Sophos Fusion detection by ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Sophos tenant service principal"],
    "features": (
        "Pass only a Sophos detection ID. Queries Detections GraphQL for the detection, its techniques and first and"
        " last contributing event IDs."
    ),
    "references": ["https://developer.sophos.com/detections-graphql/"],
    "input": "uuid, text",
    "output": "Returns a report linked to available attack-pattern and edr-report objects.",
}


QUERY = """
query Detection($input: GetByIDRequestInput!) {
  detectionRetrieveById(in: $input) {
    status
    alerts {
      list {
        id status attack_technique_ids
        metadata { title description severity first_seen_at { seconds nanos } created_at { seconds nanos } }
        events_metadata { began_at { seconds nanos } ended_at { seconds nanos } first_event_id last_event_id }
      }
    }
  }
}
"""


def _time(stamp):
    if not stamp:
        return None
    nanos = stamp["nanos"]
    if type(nanos) is not int or not 0 <= nanos < 1000000000 or type(stamp["seconds"]) is not int:
        raise ValueError
    value = observation_datetime(stamp["seconds"])
    if value is None:
        raise ValueError
    return value.replace(microsecond=nanos // 1000)


def _lookup(tenant, kind, value):
    if any(c.isspace() for c in value) or not value.isprintable():
        raise ValueError
    result = tenant.graphql(QUERY, input={"iDs": [value]})["detectionRetrieveById"]
    if result.get("status") != "OK":
        raise sophos.SophosError("Could not retrieve Sophos detections.")
    for row in sophos.records(result["alerts"]["list"]):
        if row["id"] != value:
            raise ValueError
        meta = row.get("metadata") or {}
        events = row.get("events_metadata") or {}
        began = _time(events.get("began_at"))
        ended = _time(events.get("ended_at"))
        first = began or _time(meta.get("first_seen_at"))
        last = ended
        if first is None and last is None:
            first = last = _time(meta.get("created_at"))
        title = meta.get("title") or value
        fields = [("title", title), ("type", "Sophos Fusion detection"), ("summary", meta.get("description"))]
        if meta.get("severity") is not None:
            fields.append(("summary", f"Severity {meta['severity']}"))
        report = sophos.make_object("report", fields, first, last, f"{value} {row.get('status') or ''}".strip())
        for technique in dict.fromkeys(row.get("attack_technique_ids") or []):
            pattern = sophos.make_object("attack-pattern", [("id", technique)], first, last)
            report.add_reference(pattern.uuid, "describes")
            yield pattern
        # A single contributing event may have only one of the two timestamps.
        event_times = {}
        for key, when in (("first_event_id", began), ("last_event_id", ended)):
            rn = events.get(key)
            if rn and event_times.get(rn) is None:
                event_times[rn] = when
        for rn, when in event_times.items():
            event = sophos.make_object("edr-report", [("id", rn), ("product", "Sophos Fusion event")], when, when)
            report.add_reference(event.uuid, "based-on")
            yield event
        yield report


def handler(q=False):
    return sophos.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
