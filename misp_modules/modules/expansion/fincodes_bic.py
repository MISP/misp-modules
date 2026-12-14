import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.fincodesapi.com/v2/bic/"
mispattributes = {"input": ["bic"], "format": "misp_standard"}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Fin Codes BIC Lookup",
    "description": "Identify a financial institution by its BIC using Fin Codes API, formerly SwiftCodesAPI.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Fin Codes BIC Lookup credentials"],
    "features": (
        "Sends an eight or eleven character BIC using bearer authentication. No account number or "
        "payment data is requested. This directory entry does not validate any payment or account "
        "holder."
    ),
    "references": ["https://docs.fincodesapi.com/"],
    "input": "bic",
    "output": "Returns an organization object with the bank name, BIC and available city, country and branch details.",
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for Fin Codes BIC Lookup."}
    apikey = config["apikey"].strip()
    bic = value.upper()
    if not re.fullmatch(r"[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?", bic):
        return {"error": "Expected a BIC of eight or eleven characters."}
    response = requests.get(
        API_URL + bic, headers={"Authorization": "Bearer " + apikey}, timeout=(5, 15), allow_redirects=False
    )
    if response.status_code != 200:
        return {"error": f"Fin Codes BIC Lookup returned HTTP {response.status_code}."}
    data = response.json()
    if data["success"] is not True:
        return {"error": "Fin Codes lookup failed."}
    record = data["data"]
    identifier = record["id"]
    # An eight-character BIC and its main-branch form ending in XXX are equivalent.
    if (
        not isinstance(identifier, str)
        or len(identifier) not in (8, 11)
        or identifier.ljust(11, "X") != bic.ljust(11, "X")
    ):
        return {"error": "Fin Codes returned a different BIC."}
    name = record["bank"]["name"]
    if not isinstance(name, str) or not name.strip():
        return {"error": "Missing bank name."}
    lines = [f"Fin Codes BIC: {bic}"]
    for key in ("city", "country", "branch_name"):
        item = record.get(key)
        if isinstance(item, dict):
            item = item.get("name")
        if isinstance(item, str) and item.strip():
            lines.append(key.replace("_", " ").title() + ": " + item.strip())
    obj = MISPObject("organization")
    obj.add_attribute("name", value=name.strip(), to_ids=False)
    obj.add_attribute("description", value="\n".join(lines), to_ids=False, disable_correlation=True)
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
        return {"error": "Fin Codes BIC Lookup request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Fin Codes BIC Lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
