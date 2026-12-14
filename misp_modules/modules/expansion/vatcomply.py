import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.vatcomply.com/vat"
mispattributes = {"input": ["text"], "format": "misp_standard"}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "VATComply VAT Validation",
    "description": "Check an organization VAT number against the VIES service via VATComply.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Only accepts the VAT relation of a MISP organization object with a country prefix. Other "
        "text is rejected locally. A valid number does not verify that a sender represents the "
        "business. The returned postal address is omitted."
    ),
    "references": ["https://api.vatcomply.com/docs"],
    "input": "text",
    "output": "Returns a linked annotation with the validation result and any available registered business name.",
}


def _expand(value, attribute):
    if attribute.get("object_relation") != "VAT":
        return {"error": "Select the VAT attribute of an organization object."}
    vat = value.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}[A-Z0-9]{8,12}", vat):
        return {"error": "Expected a VAT number with a country prefix."}
    response = requests.get(API_URL, params={"vat_number": vat}, timeout=(5, 20), allow_redirects=False)
    if response.status_code != 200:
        return {"error": f"VATComply VAT Validation returned HTTP {response.status_code}."}
    data = response.json()
    if data["country_code"] != vat[:2] or data["vat_number"] != vat[2:] or not isinstance(data["valid"], bool):
        return {"error": "Invalid or mismatched VATComply response."}
    status = "valid" if data["valid"] else "invalid"
    text = f"VATComply VIES status: {status}"
    name = data.get("name")
    if data["valid"] and isinstance(name, str) and name.strip() not in ("", "---"):
        text += "\nRegistered name: " + name.strip()
    obj = MISPObject("annotation")
    obj.add_attribute("text", value=text, to_ids=False, disable_correlation=True)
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
        result = _expand(attribute["value"].strip(), attribute)
        if isinstance(result, dict):
            return result
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "VATComply VAT Validation request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid VATComply VAT Validation request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
