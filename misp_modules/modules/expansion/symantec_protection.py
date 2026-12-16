from pymisp import MISPObject

from misp_modules.lib import symantec

moduleconfig = symantec.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["sha256", "domain", "hostname", "vulnerability"],
    "format": "misp_standard",
    "output": [],
    "objects": ["av-signature", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Symantec Threat Intel Protection",
    "description": "Retrieve Symantec protection records for a file hash, domain or CVE identifier.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Symantec Endpoint Security or CBX Threat Intel read access"],
    "features": (
        "Each named detection becomes an av-signature object with its Symantec technology and first definition set"
        " version. Records without a signature are preserved as annotations."
    ),
    "references": [
        "https://apidocs.securitycloud.symantec.com/#/doc?id=protection",
        "https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_protected",
    ],
    "input": "sha256, domain, hostname, vulnerability",
    "output": "Linked MISP objects (av-signature, annotation).",
}


def _parse(data, source):
    for state in symantec.rows(data, "state"):
        technology = state.get("technology")
        software = f"Symantec {technology}" if technology else "Symantec"
        version = state.get("first_defset_version")
        details = f"First definition set version: {version}" if version else ""
        if state.get("threat_name"):
            result = MISPObject("av-signature", strict=True)
            result.add_attribute("software", value=software, to_ids=False)
            result.add_attribute("signature", value=state["threat_name"], to_ids=False)
            if details:
                result.add_attribute("text", value=details, to_ids=False)
        elif technology or version:
            result = MISPObject("annotation", strict=True)
            result.add_attribute("text", value=f"{software} protection. {details}".strip(), to_ids=False)
        else:
            raise ValueError
        result.add_reference(source, "related-to")
        yield symantec.observe(result, state)


def handler(q=False):
    return symantec.expand(q, mispattributes["input"], "protection", _parse)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
