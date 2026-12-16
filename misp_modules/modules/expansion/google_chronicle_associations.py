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
    "name": "Google Chronicle Threat Associations",
    "description": "Find threat actors and malware families associated with an IOC or threat collection.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Returns threat names, types, identifiers and aliases. Actor and malware reference dates remain specific to"
        " each association."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/find",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocAssociations/fetchRelated",
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocAssociations/get",
    ],
    "input": "domain, ip-src, ip-dst, md5, sha1, sha256, text",
    "output": "Linked MISP objects (annotation, report).",
}


def _report(row):
    times = gc.seen(row, {"firstSeen": row.get("firstReferenceTime"), "lastSeen": row.get("lastReferenceTime")})
    identifier = row.get("id") or row["name"].rsplit("/", 1)[-1]
    description = gc.summary(row, "type", "description")
    names = [a["associationName"] for a in gc.rows(row, "alias") if a.get("associationName")]
    if names:
        description += "\nAliases: " + ", ".join(names)
    return gc.report(row.get("threatDisplayName") or identifier, description.strip(), times, identifier)


def _lookup(client, kind, value):
    if kind == "text" and value.startswith("iocAssociations/"):
        yield _report(client.detail("iocAssociations", value.split("/", 1)[1]))
        return
    for pivot in pivots(client, kind, value):
        for category in ("THREAT_ACTOR", "MALWARE"):
            for row in client.pages(
                "/iocAssociations:fetchRelated", "iocAssociations", associationType=category, **pivot
            ):
                yield _report(row)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
