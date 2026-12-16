import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.fdic.gov/banks/institutions"
MAX_RESULTS = 5
mispattributes = {
    "topics": ["Cryptocurrency and finance", "Identity and OSINT"],
    "input": ["target-org", "whois-registrant-org"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "ftm-Organization"],
    "analyst_data": False,
}
moduleconfig = []
moduleinfo = {
    "version": "1.1",
    "author": "MISP Project",
    "name": "FDIC BankFind Institutions",
    "description": "Find US bank records by registered organization name.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Uses a quoted legal name, for example Bank of America, National Association. Multiple "
        "historical institutions can share a name. Verify the certificate before attributing a "
        "match. No API key is required."
    ),
    "references": ["https://banks.data.fdic.gov/docs/"],
    "input": "target-org, whois-registrant-org",
    "output": (
        "Returns a summary annotation and up to five linked ftm-Organization candidates, active banks first, "
        "with FDIC certificate IDs, addresses, activity status and BankFind links."
    ),
}


def _institution(bank):
    name, city, state, cert, active = (bank[k] for k in ("NAME", "CITY", "STALP", "CERT", "ACTIVE"))
    if (
        not all(isinstance(part, str) and part.strip() and part.isprintable() for part in (name, city, state))
        or not re.fullmatch(r"[0-9]+", str(cert))
        or type(active) is not int
        or active not in (0, 1)
    ):
        raise ValueError("Invalid FDIC institution record.")

    status = "active" if active else "inactive"
    locality = f"{city}, {state}"
    address = locality
    street, zipcode = bank.get("ADDRESS"), bank.get("ZIP")
    if isinstance(street, str) and street.strip() and street.isprintable():
        address = f"{street.strip()}, {locality}"
    if isinstance(zipcode, str) and re.fullmatch(r"[0-9]{5}(?:-[0-9]{4})?", zipcode):
        address += f" {zipcode}"

    obj = MISPObject("ftm-Organization", strict=True)
    obj.comment = "Candidate FDIC BankFind match. Verify the certificate before attributing the name."
    obj.add_attribute("name", value=name, to_ids=False)
    obj.add_attribute("idNumber", value=f"FDIC {cert}", to_ids=False)
    obj.add_attribute("address", value=address, to_ids=False, disable_correlation=True)
    obj.add_attribute("status", value=status, to_ids=False, disable_correlation=True)
    obj.add_attribute("publisher", value="FDIC BankFind", to_ids=False, disable_correlation=True)
    obj.add_attribute(
        "sourceUrl", value=f"https://banks.data.fdic.gov/bankfind-suite/bankfind/details/{cert}", to_ids=False
    )
    return obj, f"{name} | FDIC {cert} | {locality} | {status}"


def _expand(value):
    if not 2 <= len(value) <= 150 or not re.fullmatch(r"[\w .,'&()\-]+", value) or not any(c.isalpha() for c in value):
        return {"error": "Expected a bank name without query operators."}
    params = {
        "filters": f'NAME:"{value}"',
        "fields": "NAME,CERT,CITY,STALP,ACTIVE,ADDRESS,ZIP",
        "format": "json",
        "sort_by": "ACTIVE",
        "sort_order": "DESC",
        "limit": MAX_RESULTS,
    }
    response = requests.get(API_URL, params=params, timeout=(5, 15), allow_redirects=False)
    if response.status_code != 200:
        return {"error": f"FDIC BankFind Institutions returned HTTP {response.status_code}."}
    payload = response.json()
    records = payload["data"]
    if not isinstance(records, list):
        return {"error": "Invalid FDIC response."}
    annotation = MISPObject("annotation")
    institutions = []
    lines = ["FDIC BankFind candidate institutions" if records else "FDIC returned no matching institution."]
    for record in records[:MAX_RESULTS]:
        institution, line = _institution(record["data"])
        institutions.append(institution)
        lines.append(line)
    meta = payload.get("meta")
    total = meta.get("total") if isinstance(meta, dict) else None
    if institutions and type(total) is int and total > len(institutions):
        lines.append(f"Showing {len(institutions)} of {total} matches.")
    annotation.add_attribute("text", value="\n".join(lines), to_ids=False, disable_correlation=True)
    return [annotation, *institutions]


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request["attribute"]
        if (
            not isinstance(attribute, dict)
            or not check_input_attribute(attribute)
            or attribute["type"] not in mispattributes["input"]
            or not isinstance(attribute["uuid"], str)
            or not isinstance(attribute["value"], str)
            or not attribute["value"].strip()
        ):
            return {"error": "Expected a supported MISP attribute with a value and UUID."}
        UUID(attribute["uuid"])
        event = MISPEvent()
        source = event.add_attribute(**attribute)
        result = _expand(attribute["value"].strip())
        if isinstance(result, dict):
            return result
        annotation, *institutions = result
        annotation.add_reference(source.uuid, "describes")
        for institution in institutions:
            institution.add_reference(source.uuid, "related-to")
            annotation.add_reference(institution.uuid, "annotates")
        for obj in result:
            set_observation_window(obj, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
            event.add_object(obj)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "FDIC BankFind Institutions request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid FDIC BankFind Institutions request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
