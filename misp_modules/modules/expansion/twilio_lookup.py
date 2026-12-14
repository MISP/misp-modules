import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://lookups.twilio.com/v2/PhoneNumbers/"
mispattributes = {"input": ["phone-number", "whois-registrant-phone"], "format": "misp_standard"}
moduleconfig = ["api_key_sid", "api_key_secret"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Twilio Basic Lookup",
    "description": "Enrich an international phone number using Twilio Basic Lookup.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Twilio Basic Lookup credentials"],
    "features": (
        "Only an E.164 number beginning with + is submitted. Uses the basic Lookup v2 endpoint "
        "with a Twilio API key SID and secret over HTTP Basic authentication. Does not request "
        "any paid data packages or caller identity. These results do not establish ownership, "
        "reachability or physical location."
    ),
    "references": ["https://www.twilio.com/docs/lookup/v2-api"],
    "input": "phone-number, whois-registrant-phone",
    "output": "Returns a phone-number object with available country and provider classification.",
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure api_key_sid and api_key_secret for Twilio Basic Lookup."}
    api_key_sid = config["api_key_sid"].strip()
    api_key_secret = config["api_key_secret"].strip()
    if not re.fullmatch(r"\+[1-9][0-9]{6,14}", value):
        return {"error": "Expected a number in international E.164 format."}
    response = requests.get(
        API_URL + "%2B" + value[1:], auth=(api_key_sid, api_key_secret), timeout=(5, 15), allow_redirects=False
    )
    if response.status_code != 200:
        return {"error": f"Twilio Basic Lookup returned HTTP {response.status_code}."}
    record = response.json()
    if record["phone_number"] != value:
        return {"error": "Twilio returned a different phone number."}
    valid = record["valid"]
    country = record.get("country_code")

    if not isinstance(valid, bool):
        return {"error": "Invalid provider validation result."}
    obj = MISPObject("phone-number")
    obj.add_attribute("phone-number", value=value, to_ids=False)
    if isinstance(country, str) and re.fullmatch("[A-Z]{2}", country):
        obj.add_attribute("country-code", value=country, to_ids=False)
    details = ["Twilio Basic Lookup numbering plan: " + ("valid" if valid else "invalid")]
    national = record.get("national_format")
    if valid and isinstance(national, str) and national.strip():
        details.append("National format: " + national.strip())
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
        return {"error": "Twilio Basic Lookup request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Twilio Basic Lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
