from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_ioc import find, ioc_objects

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Blocklists and reputation", "Threat intelligence lookups"],
    "input": ["domain", "ip-src", "ip-dst", "md5", "sha1", "sha256", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "domain-ip", "file", "ip-port", "report", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle IOC Intelligence",
    "description": "Look up Chronicle threat intelligence for a domain, IP, file hash or IOC ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Returns matching indicator objects and linked provider reports with priority, confidence, verdict counts and"
        " GTI scores."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/find",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/get",
    ],
    "input": "domain, ip-src, ip-dst, md5, sha1, sha256, text",
    "output": "Linked MISP objects (annotation, domain-ip, file, ip-port, report, url).",
}


def _lookup(client, kind, value):
    if kind == "text":
        yield from ioc_objects(client.detail("iocs", value))
    else:
        for row in find(client, kind, value):
            yield from ioc_objects(row)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
