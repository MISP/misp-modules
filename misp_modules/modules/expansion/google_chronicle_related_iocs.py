from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_associations import pivots
from misp_modules.lib.google_chronicle_ioc import ioc_objects

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Indicator sharing", "Threat actors and campaigns"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "domain-ip", "file", "ip-port", "report", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Related IOCs",
    "description": "Retrieve indicators associated with a threat actor, malware family, campaign or report.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Uses named association and threat collection resources to retrieve typed IP, domain, URL and file hash"
        " indicators."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/fetchRelated"
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, domain-ip, file, ip-port, report, url).",
}


def _lookup(client, kind, value):
    if not value.startswith(("iocAssociations/", "threatCollections/")):
        raise gc.ChronicleError("Specify iocAssociations/ID or threatCollections/ID.")
    pivot = next(pivots(client, kind, value))
    for category in ("DOMAIN", "IP", "URL", "FILE_HASH_MD5", "FILE_HASH_SHA1", "FILE_HASH_SHA256"):
        data = client.request("/iocs:fetchRelated", dict(pivot, iocType=category, pageSize=40))
        if data.get("nextPageToken"):
            client.partial = True
        for row in gc.rows(data, "iocs"):
            yield from ioc_objects(row)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
