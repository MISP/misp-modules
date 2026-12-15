import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.openweathermap.org/geo/1.0/direct"
mispattributes = {"input": ["target-location"], "format": "misp_standard"}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "OpenWeather City Geocoding",
    "description": "Resolve a city and country code to approximate coordinates.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "OpenWeather City Geocoding credentials"],
    "features": (
        "Enter a city and ISO two-letter country code such as Paris,FR. Only a single matching "
        "result is accepted. Do not send street addresses. The API key travels in the query "
        "string and may appear in HTTP debug logs."
    ),
    "references": ["https://openweathermap.org/api/geocoding-api"],
    "input": "target-location",
    "output": "Returns a geolocation with the matched locality, country code, coordinates and region when supplied.",
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for OpenWeather City Geocoding."}
    apikey = config["apikey"].strip()
    match = re.fullmatch(r"([^\W\d_][^\d,]{0,99}),\s*([A-Za-z]{2})", value)
    if not match or not all(c.isalpha() or c in " .'-" for c in match[1]):
        return {"error": "Expected a city and country code such as Paris,FR."}
    city, country = match[1].strip(), match[2].upper()
    response = requests.get(
        API_URL, params={"q": f"{city},{country}", "limit": 2, "appid": apikey}, timeout=(5, 15), allow_redirects=False
    )
    if response.status_code != 200:
        return {"error": f"OpenWeather City Geocoding returned HTTP {response.status_code}."}
    places = response.json()
    if not isinstance(places, list):
        return {"error": "Invalid OpenWeather response."}
    if not places:
        return None
    if len(places) > 1:
        return {"error": "Multiple cities matched. No unique location could be established."}
    place = places[0]
    name, code, lat, lon = place["name"], place["country"], place["lat"], place["lon"]
    if (
        code != country
        or not isinstance(name, str)
        or not name.strip()
        or type(lat) not in (float, int)
        or type(lon) not in (float, int)
        or not (-90 <= lat <= 90 and -180 <= lon <= 180)
    ):
        return {"error": "Invalid or mismatched OpenWeather location."}
    obj = MISPObject("geolocation")
    obj.comment = "Approximate city coordinates from OpenWeather"
    for relation, item in (("city", name), ("countrycode", code), ("latitude", lat), ("longitude", lon)):
        obj.add_attribute(relation, value=item, to_ids=False)
    region = place.get("state")
    if isinstance(region, str) and region.strip():
        obj.add_attribute("region", value=region.strip(), to_ids=False)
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
                "text", value="OpenWeather returned no matching place.", to_ids=False, disable_correlation=True
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "locates" if result.name == "geolocation" else "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "OpenWeather City Geocoding request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid OpenWeather City Geocoding request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
