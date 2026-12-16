from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Detection rules and queries"],
    "input": ["hostname", "domain", "ip-src", "ip-dst", "email-src", "email-dst", "md5", "sha1", "sha256"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Entity Alerts",
    "description": "Count Chronicle alerts by rule for a MISP indicator.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": "Returns one linked report per matching rule and flags results that exceed the service limit.",
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/findEntityAlerts"
    ],
    "input": "hostname, domain, ip-src, ip-dst, email-src, email-dst, md5, sha1, sha256",
    "output": "Linked MISP objects (annotation, report).",
}


def _lookup(client, kind, value):
    data = client.request(":findEntityAlerts", gc.entity_query(kind, value))
    client.partial = bool(data.get("hasMoreAlerts"))
    for row in gc.rows(data, "alertCounts"):
        if row.get("rule"):
            yield gc.report(row["rule"], f"Chronicle alerts in seven days: {int(row.get('count', 0))}", gc.seen(row))


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
