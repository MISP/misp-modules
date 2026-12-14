import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.fdic.gov/banks/institutions"
mispattributes = {"input": ["target-org", "whois-registrant-org"], "format": "misp_standard"}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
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
        "Returns an annotation with up to five candidate names, FDIC certificates, cities, states and activity flags."
    ),
}


def _expand(value):
    if not 2 <= len(value) <= 150 or not re.fullmatch(r"[\w .,'&()\-]+", value) or not any(c.isalpha() for c in value):
        return {"error": "Expected a bank name without query operators."}
    params = {"filters": f'NAME:"{value}"', "fields": "NAME,CERT,CITY,STALP,ACTIVE", "format": "json", "limit": 5}
    response = requests.get(API_URL, params=params, timeout=(5, 15), allow_redirects=False)
    if response.status_code != 200:
        return {"error": f"FDIC BankFind Institutions returned HTTP {response.status_code}."}
    records = response.json()["data"]
    if not isinstance(records, list):
        return {"error": "Invalid FDIC response."}
    if not records:
        return None
    lines = ["FDIC BankFind candidate institutions"]
    for record in records[:5]:
        bank = record["data"]
        name, city, state, cert, active = (bank[k] for k in ("NAME", "CITY", "STALP", "CERT", "ACTIVE"))
        if (
            not all(isinstance(part, str) and part.strip() and part.isprintable() for part in (name, city, state))
            or not str(cert).isdigit()
            or active not in (0, 1)
        ):
            return {"error": "Invalid FDIC institution record."}
        status = "active" if active else "inactive"
        lines.append(f"{name} | FDIC {cert} | {city}, {state} | {status}")
    obj = MISPObject("annotation")
    obj.add_attribute("text", value="\n".join(lines), to_ids=False, disable_correlation=True)
    return obj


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
        if result is None:
            result = MISPObject("annotation")
            result.add_attribute(
                "text", value="FDIC returned no matching institution.", to_ids=False, disable_correlation=True
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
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
