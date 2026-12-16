from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Threat actors and campaigns", "Threat intelligence lookups"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Collection IOC Matches",
    "description": "Check how many IOC matches Chronicle reports for a GTI threat collection.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": "Returns an exact collection match and preserves explicit zero counts.",
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.threatCollections/fetchIocMatchMetadata"
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, report).",
}


def _lookup(client, kind, value):
    data = client.request("/threatCollections:fetchIocMatchMetadata", {"threatCollections": [gc.segment(value)]})
    for row in gc.rows(data, "iocMatchMetadata"):
        if row.get("threatCollection") == value and "iocMatchesCount" in row:
            yield gc.report(
                "Chronicle collection IOC matches", f"Matches: {int(row['iocMatchesCount'])}", gc.seen(row), value
            )


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
