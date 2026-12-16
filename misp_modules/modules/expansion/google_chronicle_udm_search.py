from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_udm_search import event_objects

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Audit logs", "Network traffic", "Threat intelligence lookups"],
    "input": ["hostname", "domain", "ip-src", "ip-dst", "email-src", "email-dst", "md5", "sha1", "sha256", "url"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device", "domain-ip", "email", "file", "ip-port", "report", "url", "user-account"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle UDM Search",
    "description": "Find normalized Google SecOps events for a MISP indicator.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Builds a fixed UDM equality query from the input type and value. Each event links to selected observables"
        " grouped by event role. Raw logs and command lines are excluded."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/udmSearch"
    ],
    "input": "hostname, domain, ip-src, ip-dst, email-src, email-dst, md5, sha1, sha256, url",
    "output": "Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, report, url, user-account).",
}

FIELDS = {
    "ip-src": "ip",
    "ip-dst": "ip",
    "hostname": "hostname",
    "domain": "domain.name",
    "url": "url",
    "sha256": "file.sha256",
    "sha1": "file.sha1",
    "md5": "file.md5",
}


def _lookup(client, kind, value):
    if any(c in value for c in ('"', "\\", "*")):
        raise gc.ChronicleError("Use a literal UDM value without quotes, backslashes or wildcards.")
    if kind in ("email-src", "email-dst"):
        fields = ["network.email.from" if kind == "email-src" else "network.email.to"]
    else:
        # UDM can store a remote domain in either hostname or domain.name.
        paths = ("domain.name", "hostname") if kind == "domain" else (FIELDS[kind],)
        fields = [f"{role}.{path}" for role in ("principal", "src", "target") for path in paths]
    modifier = "" if kind in ("url", "ip-src", "ip-dst") else " nocase"
    query = " OR ".join(f'{field} = "{value}"{modifier}' for field in fields)
    data = client.request(":udmSearch", dict(gc.interval(), query=query, limit=50))
    client.partial = bool(data.get("moreDataAvailable"))
    for row in gc.rows(data, "events"):
        yield from event_objects(row)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
