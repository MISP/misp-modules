import json
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.opencorporates.com/v0.4/companies/search"
mispattributes = {
    "topics": ["Identity and OSINT"],
    "input": ["target-org", "whois-registrant-org"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = ["api_token"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "OpenCorporates Company Search",
    "description": "Find candidate company registrations for an organization name.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "OpenCorporates Company Search credentials"],
    "features": (
        "Queries OpenCorporates once with the organization name. Treat search results as "
        "candidates requiring review. No officer or contact data is imported. The API token "
        "travels in the query string so HTTP debug logs may contain it."
    ),
    "references": ["https://api.opencorporates.com/documentation/API-Reference"],
    "input": "target-org, whois-registrant-org",
    "output": (
        "Returns a linked annotation listing up to five company names, jurisdictions, "
        "registration numbers and current statuses."
    ),
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure api_token for OpenCorporates Company Search."}
    api_token = config["api_token"].strip()
    if not 2 <= len(value) <= 200 or not value.isprintable():
        return {"error": "Expected an organization name."}
    response = requests.get(
        API_URL, params={"q": value, "per_page": 5, "api_token": api_token}, timeout=(5, 15), allow_redirects=False
    )
    if response.status_code != 200:
        return {"error": f"OpenCorporates Company Search returned HTTP {response.status_code}."}
    companies = response.json()["results"]["companies"]
    if not isinstance(companies, list):
        return {"error": "Invalid OpenCorporates results."}
    if not companies:
        return None
    lines = ["OpenCorporates possible matches"]
    for match in companies[:5]:
        company = match["company"]
        parts = [company[key] for key in ("name", "jurisdiction_code", "company_number")]
        if not all(isinstance(part, str) and part.strip() for part in parts):
            return {"error": "Incomplete OpenCorporates record."}
        status = company.get("current_status")
        if isinstance(status, str) and status.strip():
            parts.append(status)
        lines.append(" | ".join(" ".join(part.split()) for part in parts))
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
        result = _expand(attribute["value"].strip(), request.get("config"))
        if isinstance(result, dict):
            return result
        if result is None:
            result = MISPObject("annotation")
            result.add_attribute(
                "text",
                value="OpenCorporates returned no candidate registrations.",
                to_ids=False,
                disable_correlation=True,
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "OpenCorporates Company Search request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid OpenCorporates Company Search request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
