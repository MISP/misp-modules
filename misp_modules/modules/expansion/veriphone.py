import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.veriphone.io/v3/verify"
mispattributes = {"input": ["phone-number", "whois-registrant-phone"], "format": "misp_standard"}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Veriphone",
    "description": "Enrich an international phone number using Veriphone.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Veriphone credentials"],
    "features": (
        "Only an E.164 number beginning with + is submitted. Uses the standard v3 mode with "
        "bearer authentication, which costs one credit for a verification. Carrier and line type "
        "describe the original allocation. Current carrier lookup is disabled. These results do "
        "not establish ownership, reachability or physical location."
    ),
    "references": ["https://veriphone.io/docs/v3"],
    "input": "phone-number, whois-registrant-phone",
    "output": "Returns a phone-number object with available country and provider classification.",
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for Veriphone."}
    apikey = config["apikey"].strip()
    if not re.fullmatch(r"\+[1-9][0-9]{6,14}", value):
        return {"error": "Expected a number in international E.164 format."}
    response = requests.get(
        API_URL,
        params={"phone": value, "mode": "static"},
        headers={"Authorization": "Bearer " + apikey},
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code != 200:
        return {"error": f"Veriphone returned HTTP {response.status_code}."}
    record = response.json()
    if record["status"] != "success" or record["phone"] != value:
        return {"error": "Veriphone did not verify the requested number."}
    valid = record["phone_valid"]
    country = record.get("country_code")

    if not isinstance(valid, bool):
        return {"error": "Invalid provider validation result."}
    obj = MISPObject("phone-number")
    obj.add_attribute("phone-number", value=value, to_ids=False)
    if isinstance(country, str) and re.fullmatch("[A-Z]{2}", country):
        obj.add_attribute("country-code", value=country, to_ids=False)
    details = ["Veriphone numbering plan: " + ("valid" if valid else "invalid")]
    for key, label in (("carrier", "Carrier"), ("phone_type", "Line type")):
        item = record.get(key)
        if isinstance(item, str) and item.strip():
            details.append(label + ": " + item.strip())
    obj.add_attribute("text", value="\n".join(details), to_ids=False, disable_correlation=True)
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
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Veriphone request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Veriphone request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
