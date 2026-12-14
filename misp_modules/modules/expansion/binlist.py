import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://lookup.binlist.net/"
mispattributes = {"input": ["bin"], "format": "misp_standard"}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Binlist Issuer Lookup",
    "description": "Look up payment card issuer metadata for fraud analysis.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Sends only a six or eight digit BIN or IIN to the public Binlist service. Full payment "
        "card numbers are rejected. The public endpoint is rate limited and issuer details may be "
        "approximate. A missing prefix returns an annotation."
    ),
    "references": ["https://binlist.net/"],
    "input": "bin",
    "output": (
        "Returns an annotation containing available scheme, type, brand, prepaid status, issuing bank and country."
    ),
}


def _expand(value):
    if not re.fullmatch(r"[0-9]{6}(?:[0-9]{2})?", value):
        return {"error": "Provide only a six or eight digit BIN or IIN."}
    response = requests.get(API_URL + value, headers={"Accept-Version": "3"}, timeout=(5, 10), allow_redirects=False)
    if response.status_code == 404:
        return None
    if response.status_code != 200:
        return {"error": f"Binlist Issuer Lookup returned HTTP {response.status_code}."}
    data = response.json()
    if not isinstance(data, dict):
        return {"error": "Invalid Binlist response."}
    lines = []
    for label, field in (
        ("Scheme", "scheme"),
        ("Type", "type"),
        ("Brand", "brand"),
        ("Bank", "bank"),
        ("Country", "country"),
    ):
        item = data.get(field)
        if field in ("bank", "country"):
            item = item.get("name") if isinstance(item, dict) else None
        if isinstance(item, str) and item.strip():
            lines.append(f"{label}: {item.strip()}")
    if isinstance(data.get("prepaid"), bool):
        lines.append("Prepaid: " + ("yes" if data["prepaid"] else "no"))
    if not lines:
        return None
    obj = MISPObject("annotation")
    obj.comment = "Binlist issuer metadata"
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
                "text",
                value="Binlist returned no issuer details for this prefix.",
                to_ids=False,
                disable_correlation=True,
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Binlist Issuer Lookup request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Binlist Issuer Lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
