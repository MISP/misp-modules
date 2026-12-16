import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://www.peeringdb.com/api/net"
mispattributes = {
    "topics": ["Network infrastructure", "Routing and ASN"],
    "input": ["AS"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "asn"],
    "analyst_data": False,
}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "PeeringDB Network",
    "description": "Look up a registered network name and type by autonomous system number.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Accepts a single AS number with or without the AS prefix. Queries the public network "
        "directory at depth zero. An unlisted ASN returns an annotation. PeeringDB "
        "entries are self-reported."
    ),
    "references": ["https://www.peeringdb.com/apidocs/"],
    "input": "AS",
    "output": "Returns an asn object with the matching network name and available network type.",
}


def _expand(value):
    match = re.fullmatch(r"(?:AS)?([0-9]{1,10})", value.upper())
    if not match or not 1 <= int(match[1]) <= 4294967295:
        return {"error": "Expected a valid autonomous system number."}
    asn = int(match[1])
    response = requests.get(
        API_URL, params={"asn": asn, "depth": 0, "fields": "asn,name,info_type"}, timeout=(5, 15), allow_redirects=False
    )
    if response.status_code != 200:
        return {"error": f"PeeringDB Network returned HTTP {response.status_code}."}
    rows = response.json()["data"]
    if rows == []:
        return None
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict) or rows[0].get("asn") != asn:
        return {"error": "PeeringDB did not return the requested network."}
    network = rows[0]
    name = network.get("name")
    if not isinstance(name, str) or not name.strip():
        return {"error": "Missing PeeringDB network name."}
    obj = MISPObject("asn")
    obj.comment = "PeeringDB network directory"
    obj.add_attribute("asn", value=f"AS{asn}", to_ids=False)
    obj.add_attribute("name", value=name.strip(), to_ids=False)
    if isinstance(network.get("info_type"), str) and network["info_type"].strip():
        obj.add_attribute("description", value=network["info_type"], to_ids=False, disable_correlation=True)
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
                "text", value="PeeringDB returned no matching network.", to_ids=False, disable_correlation=True
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "PeeringDB Network request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid PeeringDB Network request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
