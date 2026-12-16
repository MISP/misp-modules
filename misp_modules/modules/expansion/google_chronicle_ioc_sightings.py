from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_ioc import ioc_ids

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Indicator sharing", "Threat intelligence lookups"],
    "input": ["domain", "ip-src", "ip-dst", "md5", "sha1", "sha256", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle IOC Sightings",
    "description": "Retrieve the first and last time an IOC was seen in your organization.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": "Resolves indicators to Chronicle IOC IDs and looks up their local observation bounds.",
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/find",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.iocs/findFirstAndLastSeen",
    ],
    "input": "domain, ip-src, ip-dst, md5, sha1, sha256, text",
    "output": "Linked MISP objects (annotation, report).",
}


def _lookup(client, kind, value):
    for identifier in ioc_ids(client, kind, value):
        row = client.request(f"/iocs/{identifier}:findFirstAndLastSeen", version="v1alpha")
        times = gc.seen(row)
        if any(times):
            yield gc.report("Chronicle IOC sightings", "Observed in the organization", times, identifier)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
