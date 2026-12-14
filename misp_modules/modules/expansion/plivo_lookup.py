import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://lookup.plivo.com/v1/Number/"
mispattributes = {"input": ["phone-number", "whois-registrant-phone"], "format": "misp_standard"}
moduleconfig = ["auth_id", "auth_token"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Plivo Carrier Lookup",
    "description": "Enrich an international phone number using Plivo Carrier Lookup.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Plivo Carrier Lookup credentials"],
    "features": (
        "Only an E.164 number beginning with + is submitted. Requests carrier name, line type and "
        "portability status from the paid Plivo Lookup endpoint. Standard Plivo lookup charges "
        "apply. These results do not establish ownership, reachability or physical location."
    ),
    "references": ["https://www.plivo.com/docs/lookup/overview"],
    "input": "phone-number, whois-registrant-phone",
    "output": "Returns a phone-number object with available country and provider classification.",
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure auth_id and auth_token for Plivo Carrier Lookup."}
    auth_id = config["auth_id"].strip()
    auth_token = config["auth_token"].strip()
    if not re.fullmatch(r"\+[1-9][0-9]{6,14}", value):
        return {"error": "Expected a number in international E.164 format."}
    response = requests.get(
        API_URL + value, params={"type": "carrier"}, auth=(auth_id, auth_token), timeout=(5, 15), allow_redirects=False
    )
    if response.status_code != 200:
        return {"error": f"Plivo Carrier Lookup returned HTTP {response.status_code}."}
    data = response.json()
    if data["phone_number"] != value or not isinstance(data["carrier"], dict):
        return {"error": "Invalid or mismatched Plivo carrier response."}
    record = data["carrier"]
    country = data["country"]["iso2"]
    obj = MISPObject("phone-number")
    obj.add_attribute("phone-number", value=value, to_ids=False)
    if isinstance(country, str) and re.fullmatch("[A-Z]{2}", country):
        obj.add_attribute("country-code", value=country, to_ids=False)
    details = ["Plivo carrier lookup"]
    for key, label in (("name", "Carrier"), ("type", "Line type"), ("ported", "Ported")):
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
        return {"error": "Plivo Carrier Lookup request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Plivo Carrier Lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
