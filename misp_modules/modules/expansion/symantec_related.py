from pymisp import MISPObject

from misp_modules.lib import symantec

moduleconfig = symantec.CONFIG
mispattributes = {
    "topics": ["Blocklists and reputation", "Threat intelligence lookups"],
    "input": ["sha256", "domain", "hostname", "ip-src", "ip-dst", "url"],
    "format": "misp_standard",
    "output": [],
    "objects": ["file", "domain-ip", "url", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Symantec Threat Intel Related Indicators",
    "description": "Find indicators that Symantec associates with a file or network indicator.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Symantec Endpoint Security or CBX Threat Intel read access"],
    "features": (
        "Each distinct indicator becomes a file, domain-ip or url object. Reference comments record Symantec's"
        " relationship reasons. A shared actor or signature alone does not establish a DNS resolution or a malicious"
        " verdict."
    ),
    "references": [
        "https://apidocs.securitycloud.symantec.com/#/doc?id=related_api",
        "https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_data_related",
    ],
    "input": "sha256, domain, hostname, ip-src, ip-dst, url",
    "output": "Linked MISP objects (file, domain-ip, url, annotation).",
}


def _indicator(kind, value):
    if kind in ("file", "sha256"):
        return "file", "sha256", symantec.normalize("sha256", value)
    if kind == "url" or (kind == "network" and "://" in value):
        return "url", "url", symantec.normalize("url", value)
    if kind in ("network", "ip"):
        try:
            return "domain-ip", "ip", symantec.normalize("ip-dst", value)
        except ValueError:
            if kind == "ip":
                raise
    if kind in ("network", "domain"):
        return "domain-ip", "domain", symantec.normalize("domain", value)
    raise ValueError


def _parse(data, source):
    indicators = {}
    for group in symantec.rows(data, "related"):
        values = group["ioc_values"]
        if not isinstance(values, list) or not isinstance(group["relation"], str):
            raise ValueError
        for raw in values:
            key = _indicator(group["ioc_type"].lower(), raw)
            # Keep separate records if two relationships have different observation windows.
            key += (group.get("first_seen"), group.get("last_seen"))
            indicators.setdefault(key, set()).add(group["relation"])
    for (template, relation, value, first, last), reasons in indicators.items():
        obj = MISPObject(template, strict=True)
        obj.add_attribute(relation, value=value, to_ids=False)
        comment = "Symantec Threat Intel: " + ", ".join(sorted(reasons))
        obj.add_reference(source, "related-to", comment=comment)
        obj.comment = comment
        yield symantec.observe(obj, {"first_seen": first, "last_seen": last})


def handler(q=False):
    return symantec.expand(q, mispattributes["input"], "related", _parse)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
