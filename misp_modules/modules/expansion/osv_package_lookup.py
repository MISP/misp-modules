"""Look up a versioned Package URL in the Open Source Vulnerabilities database."""

import json
import re
from urllib.parse import quote
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject

OBJECT_INPUTS = ("software-component", "package-url")
mispattributes = {"input": ["uri", "purl", *OBJECT_INPUTS], "format": "misp_standard"}
moduleinfo = {
    "version": "1",
    "author": "MISP Project",
    "name": "OSV Package Lookup",
    "description": "Look up a versioned Package URL and link OSV advisories to its source.",
    "module-type": ["expansion"],
    "requirements": [
        "Access to https://api.osv.dev",
        "Standalone uri works with the standard attribute model. Native purl requires MISP support for that type.",
        "Object input requires the corresponding software-component or package-url template installed in MISP.",
    ],
    "references": ["https://google.github.io/osv.dev/post-v1-query/", "https://ossf.github.io/osv-schema/"],
    "features": "Queries the public OSV API using only the supplied Package URL. Follows paginated results.",
    "input": "A versioned uri or purl attribute, or the purl relation of a software-component or package-url object.",
    "output": "Vulnerability objects with aliases and package-specific annotations for published version evidence.",
}

QUERY_URL = "https://api.osv.dev/v1/query"
# Check for a name and a version in the package path. OSV handles ecosystem-specific validation.
VERSIONED_PURL = re.compile(
    r"(?i:pkg:[a-z][a-z0-9.+-]*)/(?:[^/?#\s]+/)*[^@/?#\s]+@[^@/?#\s]+(?:\?[^#\s]+)?(?:#[^\s]+)?"
)


def source_package(request):
    if not isinstance(request, dict):
        raise ValueError("Expected a MISP request object.")
    component = request.get("object")
    if component is not None:
        if not isinstance(component, dict) or component.get("name") not in OBJECT_INPUTS:
            raise ValueError("Expected a software-component or package-url object.")
        attributes = component.get("Attribute")
        if not isinstance(attributes, list):
            raise ValueError("Expected an object with attributes.")
        values = [a.get("value") for a in attributes if isinstance(a, dict) and a.get("object_relation") == "purl"]
        if len(values) != 1:
            raise ValueError("The object must contain one purl relation.")
        source, value = component, values[0]
    else:
        source = request.get("attribute")
        if not isinstance(source, dict) or source.get("type") not in ("uri", "purl"):
            raise ValueError("Expected a Package URL attribute.")
        value = source.get("value")
    if not isinstance(value, str) or not VERSIONED_PURL.fullmatch(value):
        raise ValueError("A versioned Package URL such as pkg:pypi/jinja2@3.1.4 is required.")
    return str(UUID(str(source.get("uuid")))), value


def advisories(purl):
    payload = {"package": {"purl": purl}}
    seen_tokens = set()
    with requests.Session() as session:
        while True:
            response = session.post(QUERY_URL, json=payload, timeout=15, allow_redirects=False)
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError("Unexpected OSV status.")
            page = response.json()
            if not isinstance(page, dict) or "error" in page or not isinstance(page.get("vulns", []), list):
                raise ValueError("Invalid OSV page.")
            yield from page.get("vulns", [])
            token = page.get("next_page_token")
            if not token:
                return
            if not isinstance(token, str) or token in seen_tokens:
                raise ValueError("Invalid OSV pagination token.")
            payload = {**payload, "page_token": token}
            seen_tokens.add(token)


def add_advisory(event, record, source_uuid):
    advisory = MISPObject("vulnerability")
    primary = record["id"]
    aliases = record.get("aliases", [])
    if not isinstance(aliases, list) or not all(isinstance(alias, str) and alias for alias in aliases):
        raise ValueError("Invalid OSV aliases.")
    for identifier in dict.fromkeys([primary, *aliases]):
        label = "OSV advisory ID" if identifier == primary else "Published alias"
        advisory.add_attribute("id", value=identifier, comment=label, to_ids=False)
    advisory.add_attribute("references", value=f"https://osv.dev/vulnerability/{quote(primary, safe='')}", to_ids=False)
    if record.get("summary"):
        advisory.add_attribute("summary", value=record["summary"], to_ids=False)
    advisory.add_reference(source_uuid, "affects")
    event.add_object(advisory)

    for affected in record.get("affected", []):
        ranges = affected.get("ranges", [])
        versions = affected.get("versions", [])
        if not ranges and not versions:
            continue
        evidence = {"package": affected.get("package"), "ranges": ranges, "versions": versions}
        # A GIT fixed event identifies a commit. Keep it with its repository and range.
        fixes = [e["fixed"] for r in ranges if r["type"] != "GIT" for e in r["events"] if "fixed" in e]
        if fixes:
            evidence["fixed_versions"] = list(dict.fromkeys(fixes))
        annotation = MISPObject("annotation")
        annotation.comment = f"{primary} affected package versions"
        annotation.add_attribute("text", value=json.dumps(evidence, indent=2), to_ids=False)
        annotation.add_reference(advisory.uuid, "describes")
        event.add_object(annotation)


def handler(q=False):
    if q is False:
        return False
    try:
        source_uuid, purl = source_package(json.loads(q))
    except (ValueError, TypeError) as exc:
        return {"error": f"Invalid lookup request: {exc}"}

    event = MISPEvent()
    seen = set()
    try:
        for record in advisories(purl):
            identifier = record["id"]
            if not isinstance(identifier, str) or not identifier:
                raise ValueError("Invalid OSV advisory ID.")
            if identifier not in seen and not record.get("withdrawn"):
                add_advisory(event, record, source_uuid)
                seen.add(identifier)
    except requests.HTTPError as exc:
        return {"error": f"OSV query failed with HTTP {exc.response.status_code}."}
    except requests.RequestException:
        return {"error": "Unable to complete the OSV query."}
    except (ValueError, TypeError, KeyError, AttributeError):
        return {"error": "OSV returned invalid advisory data or pagination."}
    return {"results": {"Object": json.loads(event.to_json()).get("Object", [])}}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=[])
