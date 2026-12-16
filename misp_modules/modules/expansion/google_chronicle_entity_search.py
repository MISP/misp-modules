from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_entities import entity_objects

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Identity and OSINT", "Threat intelligence lookups"],
    "input": [
        "hostname",
        "domain",
        "ip-src",
        "ip-dst",
        "email-src",
        "email-dst",
        "md5",
        "sha1",
        "sha256",
        "url",
        "text",
    ],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device", "domain-ip", "email", "file", "ip-port", "url", "user-account"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Entity Search",
    "description": "Resolve an indicator across Chronicle entity types.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Lets Google SecOps identify entity types without assuming a namespace or limiting the search to recent"
        " snapshots. Returns linked typed objects and entity IDs."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/searchEntities"
    ],
    "input": "hostname, domain, ip-src, ip-dst, email-src, email-dst, md5, sha1, sha256, url, text",
    "output": "Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, url, user-account).",
}


def _lookup(client, kind, value):
    data = client.request(":searchEntities", {"indicator": value})
    matches = gc.rows(data, "entities")
    client.partial = len(matches) >= 1000
    for row in matches:
        yield from entity_objects(row)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
