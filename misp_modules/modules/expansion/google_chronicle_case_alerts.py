from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "incident"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Case Alerts",
    "description": "Retrieve alerts for a Chronicle case or look up a single case alert.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Returns alert names, rule generators, product names, event counts, priority and status. Excludes custom"
        " payloads, ticket links and playbook details."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.cases.caseAlerts/list",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.cases.caseAlerts/get",
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, incident).",
}


def _lookup(client, kind, value):
    case, separator, alert = value.partition("/")
    collection = f"cases/{gc.segment(case)}/caseAlerts"
    if separator:
        alerts = [client.detail(collection, alert)]
    else:
        alerts = client.pages("/" + collection, "caseAlerts")
    for row in alerts:
        if not row["name"].startswith(f"{client.parent}/{collection}/"):
            raise ValueError
        identifier = row["name"].rsplit("/", 1)[-1]
        fields = [
            ("name", row.get("displayName") or identifier),
            ("criticality", row.get("priority")),
            ("investigation_status", row.get("status")),
            ("detection_method", row.get("ruleGenerator")),
            ("description", gc.summary(row, "product", "vendor", "eventCount", "siemAlertId")),
        ]
        yield gc.obj("incident", fields, gc.seen(row), f"Chronicle case alert {case}/{identifier}")


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
