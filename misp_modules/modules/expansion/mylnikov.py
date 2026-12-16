import json
import math
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.mylnikov.org/geolocation/wifi"
mispattributes = {
    "topics": ["Geolocation and mapping"],
    "input": ["mac-address"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "geolocation"],
    "analyst_data": False,
}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Mylnikov Wi-Fi Geolocation",
    "description": "Query the open Mylnikov dataset for an existing Wi-Fi access point BSSID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Sends one complete BSSID with data=open. Estimates can be stale or imprecise. An "
        "unlisted access point returns an annotation. Review sharing "
        "permissions for both the identifier and location."
    ),
    "references": ["https://www.mylnikov.org/"],
    "input": "mac-address",
    "output": "Returns a geolocation estimate with an optional accuracy radius in kilometers.",
}


def _expand(value):
    if not re.fullmatch(r"[0-9A-Fa-f]{2}([:-]?)(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}", value):
        return {"error": "Expected a complete BSSID."}
    bssid = bytes.fromhex(value.replace("-", "").replace(":", "")).hex(":").upper()
    response = requests.get(
        API_URL, params={"v": "1.1", "data": "open", "bssid": bssid}, timeout=(5, 10), allow_redirects=False
    )
    if response.status_code != 200:
        return {"error": f"Mylnikov Wi-Fi Geolocation returned HTTP {response.status_code}."}
    data = response.json()
    if data["result"] == 404:
        return None
    if data["result"] != 200 or not isinstance(data["data"], dict):
        return {"error": "Mylnikov did not return a valid result."}
    point = data["data"]
    lat, lon = float(str(point["lat"])), float(str(point["lon"]))
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return {"error": "Mylnikov returned invalid coordinates."}
    obj = MISPObject("geolocation")
    obj.comment = "Estimated Wi-Fi access point location from Mylnikov open data"
    obj.add_attribute("latitude", value=lat, to_ids=False)
    obj.add_attribute("longitude", value=lon, to_ids=False)
    if point.get("range") is not None:
        radius = float(str(point["range"]))
        if math.isfinite(radius) and radius >= 0:
            obj.add_attribute("accuracy-radius", value=radius / 1000, to_ids=False)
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
                "text", value="Mylnikov returned no location for this BSSID.", to_ids=False, disable_correlation=True
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "locates" if result.name == "geolocation" else "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Mylnikov Wi-Fi Geolocation request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Mylnikov Wi-Fi Geolocation request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
