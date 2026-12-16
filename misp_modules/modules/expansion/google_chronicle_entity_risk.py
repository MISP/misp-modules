from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security", "Identity and OSINT"],
    "input": ["hostname", "ip-src", "ip-dst", "email-src", "email-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "risk-assessment-report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Entity Risk",
    "description": "Retrieve Chronicle entity risk scores and detection counts.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Filters by an exact hostname, asset IP or email address and verifies the returned entity indicator before"
        " creating a risk assessment."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.entityRiskScores/query"
    ],
    "input": "hostname, ip-src, ip-dst, email-src, email-dst",
    "output": "Linked MISP objects (annotation, risk-assessment-report).",
}

FIELDS = {
    "hostname": ("hostname", "hostname"),
    "ip-src": ("asset_ip_address", "assetIpAddress"),
    "ip-dst": ("asset_ip_address", "assetIpAddress"),
    "email-src": ("email", "email"),
    "email-dst": ("email", "email"),
}


def _lookup(client, kind, value):
    field, key = FIELDS[kind]
    if '"' in value or "\\" in value or "*" in value:
        raise ValueError
    expression = f'entityIndicator.{field}="{value}"'
    for row in client.pages("/entityRiskScores:query", "entityRiskScores", version="v1alpha", filter=expression):
        raw = (row.get("entityIndicator") or {}).get(key)
        if not raw or gc.normalize(kind, raw).lower() != value.lower():
            continue
        times = gc.seen({"firstSeen": row.get("firstDetectionTime"), "lastSeen": row.get("lastDetectionTime")}, row)
        summary = gc.summary(row, "riskScore", "rawRiskScore", "detectionsCount", "riskWindowHasNewDetections")
        if summary:
            bounds = gc.summary(row.get("riskWindow") or {}, "startTime", "endTime")
            if bounds:
                summary += "\nRisk window\n" + bounds
            yield gc.obj("risk-assessment-report", [("summary", summary)], times)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
