from ipaddress import ip_address, ip_network

from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG + ["reference_list"]
mispattributes = {
    "topics": ["Blocklists and reputation", "Detection rules and queries"],
    "input": ["hostname", "domain", "ip-src", "ip-dst", "email-src", "email-dst", "md5", "sha1", "sha256", "url"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Reference List",
    "description": "Check whether an indicator appears in a configured Chronicle reference list.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Matches literal entries and IP ranges locally. The submitted indicator stays local and unrelated entries"
        " remain private."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.referenceLists/get"
    ],
    "input": "hostname, domain, ip-src, ip-dst, email-src, email-dst, md5, sha1, sha256, url",
    "output": "Linked MISP objects (annotation).",
}


def _matches(kind, value, raw, cidr):
    if cidr:
        return ip_address(value) in ip_network(raw, strict=False)
    try:
        return gc.normalize(kind, raw) == value
    except ValueError:
        return False


def _lookup(client, kind, value):
    identifier = client.config.get("reference_list")
    if not identifier:
        raise gc.ChronicleError("Configure a Chronicle reference_list ID.")
    row = client.detail("referenceLists", identifier, params={"view": "REFERENCE_LIST_VIEW_FULL"})
    syntax = row.get("syntaxType")
    cidr = syntax == "REFERENCE_LIST_SYNTAX_TYPE_CIDR"
    if cidr and kind not in ("ip-src", "ip-dst"):
        raise gc.ChronicleError("CIDR reference lists require an IP address.")
    if not cidr and syntax not in (
        None,
        "REFERENCE_LIST_SYNTAX_TYPE_UNSPECIFIED",
        "REFERENCE_LIST_SYNTAX_TYPE_PLAIN_TEXT_STRING",
    ):
        raise gc.ChronicleError("Use a plain text or CIDR reference list.")
    if any(_matches(kind, value, entry["value"], cidr) for entry in gc.rows(row, "entries")):
        yield gc.obj("annotation", [("text", f"Matched Chronicle reference list {identifier}")], gc.seen(row))


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
