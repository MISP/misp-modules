from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Detection rules and queries"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Detection Rule",
    "description": "Retrieve metadata about a Chronicle detection rule or Google curated rule.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Returns the display name, type, severity and revision or precision. Requests the basic view for custom rules"
        " and excludes source code."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.rules/get",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.curatedRules/get",
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, report).",
}


def _lookup(client, kind, value):
    if value.startswith("curatedRules/"):
        identifier = gc.segment(value.split("/", 1)[1])
        path = "/curatedRules/" + identifier
        row = client.request(path, version="v1alpha")
        # Google's curated resource schema also documents the lowercase spelling.
        if row.get("name") not in (client.parent + path, client.parent + "/curatedrules/" + identifier):
            raise ValueError
    else:
        identifier = value
        row = client.detail("rules", value, params={"view": "BASIC"})
        # BASIC may omit revisionId. Keep the rule text out of both requests.
        if not row.get("revisionId"):
            revision = client.detail("rules", value, params={"view": "REVISION_METADATA_ONLY"})
            row["revisionId"] = revision.get("revisionId")
    severity = (row.get("severity") or {}).get("displayName")
    summary = gc.summary(dict(row, severity=severity), "type", "severity", "revisionId", "precision")
    yield gc.report(row.get("displayName") or "Chronicle rule", summary, gc.seen(row), identifier)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
