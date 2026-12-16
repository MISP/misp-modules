from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_entities import indicator

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device", "domain-ip", "email", "file", "ip-port", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Alert Entities",
    "description": "Extract supported indicators from a Chronicle case alert.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Converts typed addresses, hostnames, domains, URLs, file hashes and email indicators into linked objects."
        " Internal and suspicious flags remain context."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.cases.caseAlerts.involvedEntities/list"
    ],
    "input": "text",
    "output": "Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, url).",
}

TYPES = {
    "ADDRESS": "ip-src",
    "IP": "ip-src",
    "HOSTNAME": "hostname",
    "DOMAIN": "domain",
    "DOMAIN_NAME": "domain",
    "URL": "url",
    "EMAIL": "email-src",
    "EMAILADDRESS": "email-src",
    "MD5": "md5",
    "SHA1": "sha1",
    "SHA256": "sha256",
}


def _lookup(client, kind, value):
    case, alert = value.split("/", 1)
    route = f"/cases/{gc.segment(case)}/caseAlerts/{gc.segment(alert)}/involvedEntities"
    for row in client.pages(route, "involvedEntities"):
        if not row["name"].startswith(client.parent + route + "/"):
            raise ValueError
        raw = row.get("identifier")
        category = row.get("type", "").upper()
        mapped = TYPES.get(category)
        if category in ("FILEHASH", "FILE_HASH") and raw:
            mapped = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(raw))
        if mapped:
            comment = f"Chronicle alert {value}\n" + gc.summary(row, "suspicious", "internal")
            item = indicator(mapped, raw, gc.seen(row), comment.strip())
            if item:
                yield item


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
