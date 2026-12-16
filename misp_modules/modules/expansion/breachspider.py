import json
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests
from pymisp import MISPAttribute, MISPEvent, MISPObject

from . import check_input_attribute, standard_error_message

mispattributes = {
    "topics": ["Vulnerabilities and advisories"],
    "input": ["cpe", "vulnerability"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "vulnerability"],
    "analyst_data": False,
}
moduleinfo = {
    "version": 2,
    "author": "BreachSpider",
    "description": (
        "An expansion and hover module to find the CVEs that affect an industrial (ICS/OT) or IT product at its exact"
        " version, or to look up one CVE, with BreachSpider."
    ),
    "module-type": ["expansion", "hover"],
    "name": "BreachSpider Lookup",
    "logo": "breachspider.png",
    "requirements": ["A BreachSpider API key"],
    "features": (
        "The module takes a CPE or a vulnerability attribute as input and queries the"
        " [BreachSpider API](https://breachspider.com/developers).\n\nA CPE must name a product and its version, for"
        " example `cpe:2.3:o:moxa:eds-518a_firmware:3.5:*:*:*:*:*:*:*`. The module returns an annotation with the"
        " assessment, and a vulnerability object for each CVE that is confirmed or may apply to that version. The"
        " comment of each object gives the affected range with its source, the fix, and whether CISA lists the CVE as"
        " known exploited. CVEs that likely do not affect the version are left out. An assessment without CVEs never"
        " means that the product is secure, and a product that could not be identified is reported as not assessed."
        "\n\nA vulnerability attribute must be a CVE id, and returns one vulnerability object.\n\nThe first_seen and"
        " last_seen of every object are the observation time of the lookup: the time the BreachSpider API answered,"
        " from its Date header (UTC). They are not the publication or modification dates of the CVE, which are kept"
        " in the published and modified attributes."
    ),
    "references": ["https://breachspider.com/developers", "https://breachspider.com/docs/"],
    "input": "A CPE attribute with a version, or a vulnerability attribute (CVE id).",
    "output": "Vulnerability objects, and for a CPE an annotation object with the assessment.",
}
moduleconfig = {
    "api_key": "BreachSpider API key. Required. Get one at https://breachspider.com/developers",
    "max_cves": "Maximum number of CVEs returned for a CPE, most urgent first: 1 to 250 (default: 50).",
}

API_URL = "https://breachspider.com/api/v1"
TIMEOUT = 30
USER_AGENT = "misp-modules-breachspider/1"
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def observed_at(response):
    """When BreachSpider made this observation: the API's Date header, else the time the answer arrived (UTC)."""
    try:
        observed = parsedate_to_datetime(response.headers["Date"])
        if observed.tzinfo is not None:
            return observed.astimezone(timezone.utc)
    except (KeyError, TypeError, ValueError, AttributeError):
        pass
    return datetime.now(timezone.utc).replace(microsecond=0)


class BreachSpiderError(Exception):
    """A lookup failed with a message that can be shown to the MISP user."""


def query(method, path, api_key, body=None):
    headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json", "User-Agent": USER_AGENT}
    try:
        response = requests.request(method, API_URL + path, headers=headers, json=body, timeout=TIMEOUT)
    except requests.RequestException as e:
        raise BreachSpiderError(f"Could not reach the BreachSpider API: {type(e).__name__}")
    try:
        payload = response.json()
    except ValueError:
        payload = None
    payload = payload if isinstance(payload, dict) else {}
    if response.status_code != 200:
        message = _dict(payload, "error").get("message") or response.reason
        raise BreachSpiderError(f"BreachSpider API error {response.status_code}: {message}")
    if not isinstance(payload.get("data"), dict):
        raise BreachSpiderError("The BreachSpider API returned an unexpected response.")
    return payload["data"], observed_at(response)


def _dict(data, key):
    return data.get(key) if isinstance(data.get(key), dict) else {}


def _list(data, key):
    return data.get(key) if isinstance(data.get(key), list) else []


def parse_cpe(cpe):
    """Vendor, product and version of a CPE 2.3 formatted string or a CPE 2.2 URI."""
    if cpe.lower().startswith("cpe:2.3:"):
        fields = re.split(r"(?<!\\):", cpe)[2:]
        fields = [re.sub(r"\\(.)", r"\1", field) for field in fields]
    elif cpe.lower().startswith("cpe:/"):
        fields = [requests.utils.unquote(field) for field in cpe[5:].split(":")]
    else:
        raise BreachSpiderError("The value is not a CPE.")
    part, vendor, product, version, update = (fields + [""] * 5)[:5]
    if part.lower() == "h":
        raise BreachSpiderError("A hardware CPE has no firmware version. Use the CPE of the firmware.")
    if any(field in ("", "*", "-") for field in (vendor, product, version)):
        raise BreachSpiderError("The CPE must name a vendor, a product and an exact version.")
    if update not in ("", "*", "-"):
        version = f"{version} {update}"
    return vendor, product, version


def _range(affected):
    if affected.get("is_range"):
        start, end = affected.get("version_start"), affected.get("version_end")
        parts = []
        if start:
            parts.append(f"{'from' if affected.get('version_start_inclusive') else 'after'} {start}")
        if end:
            parts.append(f"{'up to and including' if affected.get('version_end_inclusive') else 'before'} {end}")
        return " ".join(parts)
    version = affected.get("cpe_version")
    return version if version not in ("*", "-") else None


def _comment(cve):
    """What the vulnerability object has no attribute for."""
    notes = []
    if cve.get("applicability") == "CONFIRMED_AFFECTED":
        notes.append("Confirmed for this version")
    elif cve.get("applicability"):
        notes.append("Possibly affected: check the exact model or version")
    affected = _dict(cve, "affected_range")
    if versions := _range(affected):
        source = _dict(affected, "source").get("document")
        notes.append(f"Affected versions: {versions}" + (f" (source: {source})" if source else ""))
    if action := _dict(cve, "fix").get("action"):
        notes.append(f"Fix: {action}")
    elif (fixed := _dict(_dict(cve, "patch"), "fixed_in")).get("version"):
        notes.append(f"Fixed in {fixed['version']}" + (f" for {fixed['product']}" if fixed.get("product") else ""))
    if _dict(cve, "exploitation").get("kev_flagged") is True:
        notes.append("Known exploited (CISA KEV)")
    return ". ".join(notes)


def _vulnerability(cve, attribute_uuid, relationship):
    vulnerability = MISPObject("vulnerability")
    vulnerability.add_attribute("id", cve["cve_id"])
    cvss, temporal, references = _dict(_dict(cve, "scoring"), "cvss"), _dict(cve, "temporal"), _dict(cve, "references")
    for relation, value in (
        ("description", cve.get("description")),
        ("cvss-score", cvss.get("score")),
        ("cvss-string", cvss.get("vector")),
        ("published", temporal.get("published_at")),
        ("modified", temporal.get("modified_at")),
    ):
        if value not in (None, ""):
            vulnerability.add_attribute(relation, value, disable_correlation=True)
    advisories = [item.get("url") for item in _list(references, "vendor_advisories") if isinstance(item, dict)]
    for link in dict.fromkeys([*advisories, references.get("breachspider_url")]):
        if link:
            vulnerability.add_attribute("references", link, disable_correlation=True)
    vulnerability.comment = _comment(cve)
    vulnerability.add_reference(attribute_uuid, relationship)
    return vulnerability


def lookup_cve(value, api_key):
    cve_id = value.upper()
    if not CVE_ID.match(cve_id):
        raise BreachSpiderError(f"{value} is not a CVE id.")
    cve, observed = query("GET", f"/cves/{cve_id}", api_key)
    if not cve.get("cve_id"):
        raise BreachSpiderError(f"BreachSpider has no record of {cve_id}.")
    return [cve], None, observed


def lookup_cpe(value, api_key, max_cves):
    vendor, product, version = parse_cpe(value)
    asset = {"asset_id": "misp", "vendor": vendor, "product": product, "version": version}
    body = {"assets": [asset], "options": {"include_capec": False}}
    data, observed = query("POST", "/assets/correlate-cves", api_key, body)
    results = _list(data, "results")
    if not results or not isinstance(results[0], dict):
        raise BreachSpiderError("The BreachSpider API returned an unexpected response.")
    result = results[0]
    resolution = _dict(result, "resolution")
    matched = " ".join(filter(None, (_dict(resolution, key).get("name") for key in ("vendor", "product"))))
    cves = [
        cve
        for cve in _list(result, "cves")
        if cve.get("cve_id") and cve.get("applicability") in ("CONFIRMED_AFFECTED", "POSSIBLY_AFFECTED")
    ]
    text = [result.get("assessment") or "No assessment was returned. This is not a clean result."]
    if resolution.get("status") == "resolved" and matched:
        text.insert(0, f"Assessed as {matched}, version {version}.")
    if result.get("needs_review") is True:
        text.append("This result needs review.")
    if len(cves) > max_cves or _dict(result, "cves_page").get("has_more"):
        text.append(f"Only the {min(len(cves), max_cves)} most urgent CVEs are included.")
    return cves[:max_cves], " ".join(text), observed


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    attribute = request.get("attribute")
    if not attribute or not check_input_attribute(attribute):
        return {"error": f"{standard_error_message}, which should contain at least a type, a value and an uuid."}
    if attribute["type"] not in mispattributes["input"]:
        return {"error": "Wrong input attribute type."}
    config = request.get("config") or {}
    api_key = str(config.get("api_key") or "").strip()
    if not api_key:
        return {"error": "A BreachSpider API key is required."}
    try:
        max_cves = int(config.get("max_cves") or 50)
    except (TypeError, ValueError):
        max_cves = 0
    if not 1 <= max_cves <= 250:
        return {"error": "max_cves must be a number from 1 to 250."}

    value = str(attribute["value"]).strip()
    try:
        if attribute["type"] == "cpe":
            cves, assessment, observed = lookup_cpe(value, api_key, max_cves)
        else:
            cves, assessment, observed = lookup_cve(value, api_key)
    except BreachSpiderError as e:
        return {"error": str(e)}

    misp_event = MISPEvent()
    input_attribute = MISPAttribute()
    input_attribute.from_dict(**attribute)
    misp_event.add_attribute(**input_attribute)
    if assessment:
        annotation = MISPObject("annotation")
        annotation.add_attribute("text", assessment, disable_correlation=True)
        annotation.add_attribute("type", "Other", disable_correlation=True)
        annotation.add_reference(input_attribute.uuid, "annotates")
        annotation.first_seen = annotation.last_seen = observed
        misp_event.add_object(annotation)
    relationship = "affects" if attribute["type"] == "cpe" else "related-to"
    for cve in cves:
        vulnerability = _vulnerability(cve, input_attribute.uuid, relationship)
        vulnerability.first_seen = vulnerability.last_seen = observed
        misp_event.add_object(vulnerability)
    event = json.loads(misp_event.to_json())
    return {"results": {key: event[key] for key in ("Attribute", "Object") if event.get(key)}}


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
