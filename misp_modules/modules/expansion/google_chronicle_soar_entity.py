from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Case management", "Threat intelligence lookups"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle SOAR Entity",
    "description": "Look up one Google SecOps SOAR unique entity by ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Returns the entity identifier, type, network, operating system, threat source and classification flags. Custom"
        " properties and access scopes are excluded."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.uniqueEntities/get"
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, report).",
}


def _lookup(client, kind, value):
    row = client.detail("uniqueEntities", value)
    details = gc.summary(
        row, "type", "network", "operatingSystem", "threatSource", "suspicious", "internalAsset", "artifact", "enriched"
    )
    yield gc.report(row.get("identifier") or "Chronicle SOAR entity", details, gc.seen(row), value)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
