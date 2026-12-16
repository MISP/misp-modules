from misp_modules.lib import sophos

moduleconfig = sophos.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "attack-pattern", "edr-report", "process"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sophos Fusion Event",
    "description": "Retrieve a Sophos Fusion event by resource name.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Sophos tenant service principal"],
    "features": (
        "Pass only the event resource name from a case or detection, unchanged. Queries Events GraphQL for event"
        " details and related techniques."
    ),
    "references": ["https://developer.sophos.com/events-graphql/"],
    "input": "text",
    "output": "Returns an edr-report with optional process and attack-pattern objects.",
}


QUERY = """
query EventDetails($input: EventsInput!) {
  events(input: $input) {
    rn eventType summary eventTime values
    additionalData { mitreAttackTechniques { id } }
  }
}
"""


def _lookup(tenant, kind, value):
    if any(c.isspace() for c in value) or not value.isprintable():
        raise ValueError
    data = tenant.graphql(QUERY, input={"rns": [value]})
    for row in sophos.records(data["events"]):
        if row["rn"] != value:
            raise ValueError
        when = row["eventTime"]
        values = row["values"]
        fields = [
            ("id", value),
            ("product", "Sophos Fusion"),
            ("comment", row["summary"]),
            ("hostname", values.get("hostname")),
        ]
        report = sophos.make_object("edr-report", fields, when, when, row["eventType"])
        if row["eventType"] == "PROCESS" and values.get("image_path"):
            process = sophos.make_object("process", [("image", values["image_path"])], when, when)
            report.add_reference(process.uuid, "describes")
            yield process
        additional = row.get("additionalData") or {}
        for technique in sophos.records(additional.get("mitreAttackTechniques") or []):
            pattern = sophos.make_object("attack-pattern", [("id", technique["id"])], when, when)
            report.add_reference(pattern.uuid, "related-to")
            yield pattern
        yield report


def handler(q=False):
    return sophos.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
