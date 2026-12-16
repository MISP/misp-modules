from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_entities import entity_objects

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Endpoint security", "Identity and OSINT", "Threat intelligence lookups"],
    "input": ["hostname", "domain", "ip-src", "ip-dst", "email-src", "email-dst", "md5", "sha1", "sha256", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device", "domain-ip", "email", "file", "ip-port", "url", "user-account"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Entity",
    "description": "Retrieve Google SecOps entity snapshots for a MISP indicator or entity ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Maps device names, network indicators, hashes and account identifiers from entity snapshots. Each result"
        " references the input attribute."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/summarizeEntity",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.entities/get",
    ],
    "input": "hostname, domain, ip-src, ip-dst, email-src, email-dst, md5, sha1, sha256, text",
    "output": "Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, url, user-account).",
}


def _lookup(client, kind, value):
    if kind == "text":
        yield from entity_objects(client.detail("entities", value))
        return
    params = gc.entity_query(kind, value)
    params["includeAllUdmEventTypesForFirstLastSeen"] = "true"
    data = client.request(":summarizeEntity", params)
    for row in gc.rows(data, "entities"):
        yield from entity_objects(row)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
