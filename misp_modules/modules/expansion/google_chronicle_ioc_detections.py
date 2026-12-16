from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_ioc import ioc_ids

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Threat intelligence lookups"],
    "input": ["domain", "ip-src", "ip-dst", "md5", "sha1", "sha256", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle IOC Detections",
    "description": "Find curated Chronicle detections associated with an IOC.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Returns detection IDs, device names, IPs, log sources, priority and actions without exporting user"
        " identifiers."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/find",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.iocs/searchCuratedDetectionsForIoc",
    ],
    "input": "domain, ip-src, ip-dst, md5, sha1, sha256, text",
    "output": "Linked MISP objects (annotation, edr-report).",
}


def _lookup(client, kind, value):
    for identifier in ioc_ids(client, kind, value):
        route = f"/iocs/{identifier}:searchCuratedDetectionsForIoc"
        for row in client.pages(route, "detections", version="v1alpha", **gc.interval("timestampRange")):
            fields = [
                ("event", "Chronicle curated detection"),
                ("id", row.get("detectionId")),
                ("product", row.get("logSource")),
                ("hostname", row.get("assetHostname")),
                ("comment", gc.summary(row, "priority", "icScore", "deviceAction")),
            ]
            if row.get("assetIp"):
                fields.append(("ip", gc.normalize("ip-src", row["assetIp"])))
            yield gc.obj(
                "edr-report", fields, gc.seen(row, point=row.get("detectionTime")), "Chronicle IOC " + identifier
            )


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
