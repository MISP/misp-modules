from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_udm_search import event_objects

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Audit logs", "Case management"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device", "domain-ip", "email", "file", "ip-port", "report", "url", "user-account"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Case Events",
    "description": "Retrieve normalized events for a Chronicle case or one of its detections.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Converts selected event metadata and typed UDM observables into linked objects. Case evidence payloads and raw"
        " logs are excluded."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.cases.events/list",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.cases.detections.events/list",
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, report, url, user-account).",
}


def _lookup(client, kind, value):
    case, separator, detection = value.partition("/")
    parent = f"/cases/{gc.segment(case)}"
    route = parent + (f"/detections/{gc.segment(detection)}" if separator else "") + "/events"
    for row in client.pages(route, "caseEvents", version="v1alpha"):
        if not row["name"].startswith((client.parent + parent + "/events/", client.parent + route + "/")):
            raise ValueError
        yield from event_objects(row)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
