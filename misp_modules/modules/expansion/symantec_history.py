from pymisp import MISPObject

from misp_modules.lib import symantec
from misp_modules.lib.observation_times import observation_datetime

moduleconfig = symantec.CONFIG
mispattributes = {
    "topics": ["Blocklists and reputation"],
    "input": ["domain", "hostname", "ip-src", "ip-dst", "url"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Symantec Threat Intel Network History",
    "description": "Retrieve Symantec category changes and risk level history for a network indicator.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Symantec Endpoint Security or CBX Threat Intel read access"],
    "features": (
        "Each update becomes a separate annotation linked to the input. Categories and risk levels have independent"
        " timelines. The modification date records when Symantec updated that entry."
    ),
    "references": [
        "https://apidocs.securitycloud.symantec.com/#/doc?id=insight_api",
        "https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_insight",
    ],
    "input": "domain, hostname, ip-src, ip-dst, url",
    "output": "Linked MISP objects (annotation).",
}


def _parse(data, source):
    for key in ("categorization_history", "threat_risk_level_history"):
        for row in symantec.rows(data, key):
            if key == "categorization_history":
                categories = [f"{c['name']} ({c['id']})" for c in symantec.rows(row, "categories")]
                text = "Categories: " + (", ".join(categories) or "none")
            else:
                if type(row["level"]) is not int:
                    raise ValueError
                text = f"Risk level: {row['level']}"
            note = MISPObject("annotation", strict=True)
            note.add_attribute("text", value=f"Symantec Threat Intel — {text}", to_ids=False)
            updated = observation_datetime(row.get("updated"))
            if updated:
                note.add_attribute("modification-date", value=updated, to_ids=False)
            note.add_reference(source, "describes")
            yield symantec.observe(note, row)


def handler(q=False):
    return symantec.expand(q, mispattributes["input"], "history", _parse)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
