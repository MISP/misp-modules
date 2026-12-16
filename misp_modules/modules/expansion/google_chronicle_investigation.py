from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Investigation",
    "description": "Retrieve Chronicle investigation status, verdict and finding dates.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Returns investigation metadata and linked finding references. Narrative text, notebook content and recommended"
        " actions are excluded."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.investigations/get"
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, report).",
}


def _lookup(client, kind, value):
    row = client.detail("investigations", value, version="v1alpha")
    summary = gc.summary(row, "status", "verdict", "severity", "confidence", "confidenceScore", "triggerType")
    report = gc.report(row.get("displayName") or "Chronicle investigation", summary, gc.seen(row), value)
    yield report
    for number, finding in enumerate(gc.rows(row, "findings"), 1):
        times = gc.seen(finding, {"firstSeen": finding.get("eventTime")})
        if any(times):
            result = gc.report(f"Chronicle finding {number}", "Investigation " + value, times)
            result.add_reference(report.uuid, "part-of")
            yield result


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
