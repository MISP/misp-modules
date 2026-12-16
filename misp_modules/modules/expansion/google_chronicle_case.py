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
    "name": "Google Chronicle Case",
    "description": "Retrieve a Google SecOps case by case ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Maps case status, priority, stage, source, score and alert count to an incident. Free-form notes, assignments"
        " and user details are excluded."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.cases/get"
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, incident).",
}


def _lookup(client, kind, value):
    row = client.detail("cases", value)
    fields = [
        ("name", row.get("displayName") or "Chronicle case " + value),
        ("criticality", row.get("priority")),
        ("investigation_status", row.get("status")),
        ("incident_type", row.get("type")),
        ("description", gc.summary(row, "stage", "source", "alertCount", "workflowStatus")),
    ]
    if row.get("score") is not None:
        fields.append(("score", f"Chronicle: {row['score']}"))
    yield gc.obj("incident", fields, gc.seen(row), "Chronicle case " + value)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
