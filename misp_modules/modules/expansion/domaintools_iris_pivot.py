"""DomainTools Iris Pivot using the provider reference query conventions."""

from misp_modules.lib.domaintools_iris import PIVOT_MAP, REFERENCE, enrich

mispattributes = {
    "topics": ["Certificates and keys", "DNS and passive DNS", "Domains and WHOIS"],
    "input": list(PIVOT_MAP) if "pivot" == "pivot" else ["domain"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "domain-ip", "whois", "x509"],
    "analyst_data": False,
}
moduleconfig = ["username", "api_key", "results_limit"] + (["guided_pivot_threshold"] if "pivot" == "pivot" else [])
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "DomainTools Iris Pivot",
    "description": "Retrieve DomainTools Iris Pivot results using the provider reference field and query conventions.",
    "module-type": ["expansion"] + ([] if "pivot" == "pivot" else ["hover"]),
    "data-source": "external",
    "logo": "domaintools.png",
    "requirements": ["requests", "PyMISP"],
    "features": (
        "See https://misp.github.io/misp-modules/domaintools/ for services, account requirements, limits and result"
        " mapping."
    ),
    "references": [REFERENCE],
    "input": ", ".join(mispattributes["input"]),
    "output": "Referenced domain, WHOIS, DNS, certificate and annotation objects; new attributes use to_ids=false.",
}


def handler(q=False):
    return enrich(q, "pivot")


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
