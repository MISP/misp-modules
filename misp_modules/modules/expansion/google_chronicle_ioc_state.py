from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_ioc import ioc_ids

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Threat intelligence lookups"],
    "input": ["domain", "ip-src", "ip-dst", "md5", "sha1", "sha256", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle IOC State",
    "description": "Check the review state of a Chronicle IOC.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": "Reports whether the IOC is matched, reviewed or muted without changing its state.",
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/find",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.iocs/getIocState",
    ],
    "input": "domain, ip-src, ip-dst, md5, sha1, sha256, text",
    "output": "Linked MISP objects (annotation).",
}


def _lookup(client, kind, value):
    for identifier in ioc_ids(client, kind, value):
        path = f"/iocs/{identifier}/iocState"
        row = client.request(path, version="v1alpha")
        if row.get("name") != client.parent + path:
            raise ValueError
        if row.get("state"):
            yield gc.obj("annotation", [("text", f"Chronicle IOC {identifier} state: {row['state']}")], gc.seen(row))


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
