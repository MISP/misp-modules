from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_entities import entity_objects

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Endpoint security", "Threat actors and campaigns"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": [
        "annotation",
        "device",
        "domain-ip",
        "email",
        "file",
        "ip-port",
        "risk-assessment-report",
        "url",
        "user-account",
    ],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Collection Entities",
    "description": "Find entities connected to a Chronicle threat collection.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Links each associated entity to its risk assessment where present. Entity sightings and risk detection dates"
        " are kept separate."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.threatCollections/fetchEntityMetadata"
    ],
    "input": "text",
    "output": (
        "Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, risk-assessment-report, url,"
        " user-account)."
    ),
}


def _lookup(client, kind, value):
    route = f"/threatCollections/{gc.segment(value)}:fetchEntityMetadata"
    for row in client.pages(route, "entityMetadata"):
        entity = row["entity"]
        risk = entity.get("riskScore") or {}
        summary = gc.summary(risk, "riskScore", "normalizedRiskScore", "detectionsCount")
        assessment = None
        if summary:
            times = gc.seen(
                {"firstSeen": risk.get("firstDetectionTime"), "lastSeen": risk.get("lastDetectionTime")}, risk
            )
            assessment = gc.obj("risk-assessment-report", [("summary", summary)], times)
            yield assessment
        for item in entity_objects(entity):
            if assessment:
                item.add_reference(assessment.uuid, "assessed-by")
            yield item


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
