import re

from misp_modules.lib import microsoft_graph as graph

moduleconfig = graph.CONFIG
mispattributes = {
    "topics": ["Certificates and keys"],
    "input": ["x509-fingerprint-sha1"],
    "format": "misp_standard",
    "objects": ["x509"],
    "output": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Microsoft Graph TLS Certificate",
    "description": "Find a TLS certificate by its SHA-1 fingerprint in Microsoft Threat Intelligence.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Microsoft Graph ThreatIntelligence.Read.All"],
    "features": (
        "Run the expansion on an x509-fingerprint-sha1 attribute. Graph searches for the exact SHA-1. The module checks"
        " the returned digest and maps the serial number, issuer, subject, alternative DNS names, IP addresses and"
        " validity dates to an x509 object."
    ),
    "references": [graph.DOCS + "security-threatintelligence-list-sslcertificates?view=graph-rest-1.0"],
    "input": "x509-fingerprint-sha1",
    "output": "Linked MISP objects using the following templates: x509.",
}


def _fields(row, sha1):
    yield "x509-fingerprint-sha1", sha1
    yield "serial-number", row.get("serialNumber")
    yield "version", row.get("sslVersion")
    for key, relation in (("issueDateTime", "validity-not-before"), ("expirationDateTime", "validity-not-after")):
        if stamp := graph.date(row.get(key)):
            yield relation, stamp.isoformat()
    for party in ("issuer", "subject"):
        info = graph.child(row, party)
        address = graph.child(info, "address")
        for key, relation in (
            ("commonName", "common-name"),
            ("organizationName", "organization"),
            ("organizationUnitName", "organizational-unit"),
        ):
            yield f"{party}-{relation}", info.get(key)
        for key, relation in (
            ("countryOrRegion", "country"),
            ("state", "state-or-province-name"),
            ("city", "locality"),
        ):
            yield f"{party}-{relation}", address.get(key)
    names = graph.child(row, "subject").get("alternateName")
    if isinstance(names, list):
        for name in dict.fromkeys(graph.text(n) for n in names):
            if ip := graph.address(name):
                yield "ip", ip
            elif name:
                try:
                    prefix = "*." if name.startswith("*.") else ""
                    yield "dns_names", prefix + graph.hostname(name.removeprefix("*."))
                except (ValueError, UnicodeError):
                    continue


def _lookup(client, kind, value, source):
    if not re.fullmatch(r"(?:[a-fA-F0-9]{40}|(?:[a-fA-F0-9]{2}:){19}[a-fA-F0-9]{2})", value):
        raise graph.GraphError("Provide a SHA-1 certificate fingerprint.")
    sha1 = value.replace(":", "").lower()
    result = client.get("threatIntelligence/sslCertificates", **{"$search": f'"sha1:{sha1}"', "$top": 1})
    for row in graph.records(result.get("value")):
        if graph.text(row.get("sha1")).lower() == sha1:
            obj = graph.make_object("x509", row, _fields(row, sha1), "TLS certificate")
            obj.add_reference(source, "related-to")
            yield obj
            return


def handler(q=False):
    return graph.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
