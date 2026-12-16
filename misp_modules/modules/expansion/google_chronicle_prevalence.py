from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Malware and file reputation", "Threat intelligence lookups"],
    "input": ["domain", "ip-src", "ip-dst", "md5", "sha1", "sha256", "hostname"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Indicator Prevalence",
    "description": "Retrieve Chronicle prevalence counts for an indicator.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": "Reports indicator and top private domain prevalence snapshots separately and preserves zero counts.",
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/summarizeEntity"
    ],
    "input": "domain, ip-src, ip-dst, md5, sha1, sha256, hostname",
    "output": "Linked MISP objects (annotation, report).",
}


def _lookup(client, kind, value):
    params = gc.entity_query(kind, value)
    if kind.startswith("ip-"):
        params["fieldAndValue.valueType"] = "RESOLVED_IP_ADDRESS"
    params["returnPrevalence"] = "true"
    data = client.request(":summarizeEntity", params)
    for key, label in (("prevalenceResult", "Chronicle"), ("tpdPrevalenceResult", "Top private domain")):
        for row in gc.rows(data, key):
            if row.get("prevalenceTime"):
                yield gc.report(
                    label + " prevalence", f"{row['prevalenceTime']} | count: {int(row.get('count', 0))}", gc.seen(row)
                )


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
