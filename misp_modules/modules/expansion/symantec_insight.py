from pathlib import Path

from pymisp import MISPObject

from misp_modules.lib import symantec

moduleconfig = symantec.CONFIG
mispattributes = {
    "topics": ["Blocklists and reputation", "Malware and file reputation"],
    "input": ["sha256", "domain", "hostname", "ip-src", "ip-dst", "url"],
    "format": "misp_standard",
    "output": [],
    "objects": ["reputation", "report", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Symantec Threat Intel Insight",
    "description": (
        "Look up file and network reputation, confidence, prevalence and targeting in Symantec Threat Intel."
    ),
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Symantec Endpoint Security or CBX Threat Intel read access"],
    "features": (
        "The reputation object maps BAD to malicious, GOOD to benign and UNKNOWN to unknown. The score is reputation"
        " confidence. Symantec's original verdict, prevalence, target countries and industries, actors, network"
        " categories and risk level are kept in the object text. Associated bulletins become linked report objects."
    ),
    "references": [
        "https://apidocs.securitycloud.symantec.com/#/doc?id=insight_api",
        "https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_insight",
    ],
    "input": "sha256, domain, hostname, ip-src, ip-dst, url",
    "output": "Linked MISP objects (reputation, report, annotation).",
}


VERDICTS = {"BAD": "malicious", "GOOD": "benign", "UNKNOWN": "unknown"}


def _context(data):
    for key, label in (("prevalence", "Prevalence"), ("prevalence_band", "Prevalence band")):
        if data.get(key):
            yield f"{label}: {data[key]}"
    targets = data.get("target_orgs") or {}
    for label, values in (
        ("Countries", targets.get("top_countries")),
        ("Industries", targets.get("top_industries")),
        ("Actors", data.get("actors")),
    ):
        if values:
            if not isinstance(values, list):
                raise ValueError
            yield f"{label}: {', '.join(values)}"
    risk = (data.get("threat_risk_level") or {}).get("level")
    if risk is not None:
        yield f"Risk level: {risk}"
    for category in symantec.rows(data.get("categorization") or {}, "categories"):
        yield f"Category: {category['name']} ({category['id']})"


def _parse(data, source):
    verdict = data.get("reputation")
    score = data.get("reputation_confidence")
    context = list(_context(data))
    if verdict or score is not None:
        # The PyMISP version in poetry.lock predates the upstream reputation template.
        report = MISPObject(
            "reputation", strict=True, misp_objects_path_custom=Path(__file__).resolve().parents[2] / "data"
        )
        report.add_attribute("source", value="Symantec Threat Intel", to_ids=False)
        if verdict:
            report.add_attribute("classification", value=VERDICTS[verdict], to_ids=False)
            context.insert(0, f"Symantec verdict: {verdict}")
        if score is not None:
            if type(score) is not int or not 0 <= score <= 100:
                raise ValueError
            report.add_attribute("score", value=str(score), to_ids=False)
    elif context or data.get("first_seen") or data.get("last_seen"):
        report = MISPObject("annotation", strict=True)
        context.insert(0, "Symantec Threat Intel Insight")
    else:
        report = None
    if report is not None:
        if context:
            report.add_attribute("text", value="\n".join(context), to_ids=False)
        report.add_reference(source, "describes")
        yield symantec.observe(report, data)

    for ref in symantec.rows(data, "associated_references"):
        bulletin = MISPObject("report", strict=True)
        bulletin.add_attribute("link", value=symantec.normalize("url", ref["url"]), to_ids=False)
        if ref.get("description"):
            bulletin.add_attribute("title", value=ref["description"], to_ids=False)
        bulletin.add_reference(source, "related-to")
        yield symantec.observe(bulletin, ref)


def handler(q=False):
    return symantec.expand(q, mispattributes["input"], "insight", _parse)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
