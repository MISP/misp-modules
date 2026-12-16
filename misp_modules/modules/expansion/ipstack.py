import json
from ipaddress import ip_address
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.ipstack.com/"
mispattributes = {
    "topics": ["Geolocation and mapping"],
    "input": ["ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "geolocation"],
    "analyst_data": False,
}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "IPstack Geolocation",
    "description": "Retrieve IPstack location data for one public IPv4 or IPv6 address.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "IPstack Geolocation credentials"],
    "features": (
        "Requires an IPstack plan with HTTPS access. Only public unicast addresses are submitted. "
        "The access key is a query parameter and may appear in HTTP debug or proxy logs. An IP "
        "location is an estimate."
    ),
    "references": ["https://docs.apilayer.com/ipstack/docs/quickstart-guide"],
    "input": "ip-src, ip-dst",
    "output": "Returns an estimated geolocation with available country, region, city, postal code and coordinate pair.",
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for IPstack Geolocation."}
    apikey = config["apikey"].strip()
    ip = ip_address(value)
    if not ip.is_global or ip.is_multicast or "%" in value:
        return {"error": "IPstack requires a public unicast IP address."}
    response = requests.get(API_URL + str(ip), params={"access_key": apikey}, timeout=(5, 15), allow_redirects=False)
    if response.status_code != 200:
        return {"error": f"IPstack Geolocation returned HTTP {response.status_code}."}
    data = response.json()
    if (
        not isinstance(data, dict)
        or data.get("success") is False
        or not isinstance(data.get("ip"), str)
        or ip_address(data["ip"]) != ip
    ):
        return {"error": "IPstack did not return the requested IP address."}
    obj = MISPObject("geolocation")
    obj.comment = "IPstack location estimate"
    for key, relation in (
        ("country_code", "countrycode"),
        ("country_name", "country"),
        ("region_name", "region"),
        ("city", "city"),
    ):
        item = data.get(key)
        if isinstance(item, str) and item.strip():
            obj.add_attribute(relation, value=item.strip(), to_ids=False)
    lat, lon = data.get("latitude"), data.get("longitude")
    if type(lat) in (float, int) and type(lon) in (float, int) and -90 <= lat <= 90 and -180 <= lon <= 180:
        obj.add_attribute("latitude", value=lat, to_ids=False)
        obj.add_attribute("longitude", value=lon, to_ids=False)
    if not obj.attributes:
        return None
    if isinstance(data.get("zip"), str) and data["zip"].strip():
        obj.add_attribute("zipcode", value=data["zip"].strip(), to_ids=False)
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
                value="IPstack returned no usable location for this address.",
                to_ids=False,
                disable_correlation=True,
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "locates" if result.name == "geolocation" else "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "IPstack Geolocation request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid IPstack Geolocation request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
