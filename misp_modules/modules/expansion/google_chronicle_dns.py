from ipaddress import ip_address

from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["DNS and passive DNS", "Network traffic"],
    "input": ["domain", "ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "passive-dns"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle DNS Answers",
    "description": "Retrieve DNS answers observed by Chronicle for a domain or IP.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Converts matching A, AAAA and CNAME answers into passive DNS objects. Record owner and type are checked for"
        " each answer."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/udmSearch"
    ],
    "input": "domain, ip-src, ip-dst",
    "output": "Linked MISP objects (annotation, passive-dns).",
}


def _lookup(client, kind, value):
    field = "name" if kind == "domain" else "data"
    literal = value.rstrip(".")
    query = f'network.dns.answers.{field} = "{literal}"'
    if kind == "domain":
        query += f' nocase OR network.dns.answers.name = "{literal}." nocase'
    data = client.request(":udmSearch", dict(gc.interval(), query=query, limit=50))
    client.partial = bool(data.get("moreDataAvailable"))
    for event in gc.rows(data, "events"):
        udm = event["udm"]
        metadata = udm.get("metadata") or {}
        dns = (udm.get("network") or {}).get("dns") or {}
        for row in gc.rows(dns, "answers"):
            record = {1: "A", 28: "AAAA", 5: "CNAME"}.get(row.get("type"))
            if not record or not row.get("name") or not row.get("data"):
                continue
            try:
                owner = gc.normalize("domain", row["name"].rstrip("."))
                if record == "CNAME":
                    content = gc.normalize("domain", row["data"].rstrip("."))
                else:
                    content = gc.normalize("ip-src", row["data"])
                    if ip_address(content).version != (4 if record == "A" else 6):
                        continue
            except ValueError:
                continue
            if (owner if kind == "domain" else content) != literal:
                continue
            times = gc.seen(row, metadata, point=metadata.get("eventTimestamp"))
            yield gc.obj("passive-dns", [("rrtype", record), ("rrname", owner), ("rdata", content)], times)


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
