from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_entities import entity_objects

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Network infrastructure", "Threat intelligence lookups"],
    "input": ["hostname", "domain", "ip-src", "ip-dst", "email-src", "email-dst", "md5", "sha1", "sha256"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device", "domain-ip", "email", "file", "ip-port", "url", "user-account"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Related Entities",
    "description": "Find entities associated with an indicator in Google SecOps.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Converts related assets, domains, IPs, users and files into linked MISP objects with individual sighting"
        " dates."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/findRelatedEntities"
    ],
    "input": "hostname, domain, ip-src, ip-dst, email-src, email-dst, md5, sha1, sha256",
    "output": "Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, url, user-account).",
}


def _lookup(client, kind, value):
    params = gc.entity_query(kind, value)
    params.update(limit=100, includeAllUdmEventTypesForFirstLastSeen="true")
    data = client.request(":findRelatedEntities", params)
    client.partial = bool(data.get("hasMoreEntities"))
    for row in gc.rows(data, "relatedEntities"):
        yield from entity_objects(row)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
