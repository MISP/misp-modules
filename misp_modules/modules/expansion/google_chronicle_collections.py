from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_associations import pivots

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Threat actors and campaigns", "Threat intelligence lookups"],
    "input": ["domain", "ip-src", "ip-dst", "md5", "sha1", "sha256", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Threat Collections",
    "description": "Find campaigns and intelligence reports related to an indicator or threat association.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": "Maps collection names, IDs, types and executive summaries without importing full report content.",
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/find",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.threatCollections/fetchRelated",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.threatCollections/get",
    ],
    "input": "domain, ip-src, ip-dst, md5, sha1, sha256, text",
    "output": "Linked MISP objects (annotation, report).",
}


def _report(row):
    identifier = row["name"].rsplit("/", 1)[-1]
    details = gc.summary(
        row, "threatCollectionType", "executiveSummary" if row.get("executiveSummary") else "description"
    )
    return gc.report(row.get("displayName") or identifier, details, gc.seen(row), identifier)


def _lookup(client, kind, value):
    if kind == "text" and value.startswith("threatCollections/"):
        yield _report(client.detail("threatCollections", value.split("/", 1)[1]))
        return
    for pivot in pivots(client, kind, value):
        for category in ("CAMPAIGN", "REPORT"):
            for row in client.pages(
                "/threatCollections:fetchRelated", "threatCollections", threatCollectionType=category, **pivot
            ):
                yield _report(row)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
