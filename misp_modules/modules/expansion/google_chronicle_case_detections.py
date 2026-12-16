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
    "name": "Google Chronicle Case Detections",
    "description": "Retrieve detection summaries for a Google SecOps case.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Maps rule identifiers, severity, priority and threat names to incidents. Linked event payloads, rule variables"
        " and outcomes remain private."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.cases.detections/list"
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, incident).",
}


def _lookup(client, kind, value):
    route = f"/cases/{gc.segment(value)}/detections"
    for row in client.pages(route, "caseDetections", version="v1alpha"):
        if not row["name"].startswith(client.parent + route + "/"):
            raise ValueError
        identifier = row["name"].rsplit("/", 1)[-1]
        collection = row.get("collection") or {}
        for result in gc.rows(collection, "detection"):
            name = result.get("ruleName") or result.get("displayName") or result.get("threatName") or identifier
            fields = [
                ("name", name),
                ("criticality", result.get("severity")),
                ("detection_method", result.get("ruleId")),
                ("description", gc.summary(result, "priority", "threatName", "confidence", "ruleVersion")),
            ]
            yield gc.obj(
                "incident",
                fields,
                gc.seen(result, collection, point=collection.get("detectionTime")),
                f"Chronicle detection {value}/{identifier}",
            )


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
