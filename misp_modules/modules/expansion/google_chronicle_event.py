from urllib.parse import unquote

from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_udm_search import event_objects, event_path

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Audit logs", "Digital forensics"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device", "domain-ip", "email", "file", "ip-port", "report", "url", "user-account"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Event",
    "description": "Retrieve a single Chronicle UDM event by event ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Returns selected event metadata, devices and observables. An optional enriched lookup records the names of"
        " enrichment sources without exporting raw field contents."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.events/get",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.events/fetchEnrichedEvent",
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, report, url, user-account).",
}


def _lookup(client, kind, value):
    enriched = value.startswith("enriched/")
    path = event_path(value.removeprefix("enriched/"))
    row = client.request(path + (":fetchEnrichedEvent" if enriched else ""))
    if not enriched and unquote(row.get("name", "")) != unquote(client.parent + path):
        raise ValueError
    for item in event_objects(row):
        if enriched and item.name == "report":
            sources = set()
            for group in (row.get("udmEnrichedFields") or {}).values():
                for source in gc.rows(group, "sources"):
                    if source.get("displayName"):
                        sources.add(source["displayName"])
            if sources:
                item.comment = "Enrichment sources: " + ", ".join(sorted(sources))
        yield item


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
