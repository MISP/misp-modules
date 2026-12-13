import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.wigle.net/api/v2/network/search"
mispattributes = {"input": ["mac-address"], "format": "misp_standard"}
moduleconfig = ["api_name", "api_token"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "WiGLE Wi-Fi Geolocation",
    "description": "Look up the estimated location of a Wi-Fi access point by BSSID in WiGLE.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "WiGLE API name and token"],
    "features": (
        "Sends one complete BSSID to WiGLE on expansion. An exact match provides the estimated location "
        "and available first and last observation times. Locations can be stale or imprecise."
    ),
    "references": ["https://api.wigle.net/swagger#/", "https://wigle.net/account"],
    "input": "A mac-address attribute containing a Wi-Fi BSSID.",
    "output": "A geolocation object linked to the original MAC address when location data is available.",
}


class WiGLEError(ValueError):
    pass


def _bssid(value):
    if not isinstance(value, str):
        return None
    value = value.strip().upper()
    # WiGLE also accepts prefixes. Only send complete addresses with consistent separators.
    if not re.fullmatch(r"[0-9A-F]{2}([:-]?)(?:[0-9A-F]{2}\1){4}[0-9A-F]{2}", value):
        return None
    return bytes.fromhex(value.replace(":", "").replace("-", "")).hex(":").upper()


def _lookup(bssid, config):
    if not isinstance(config, dict):
        raise WiGLEError("WiGLE configuration must be a JSON object.")
    name, token = config.get("api_name"), config.get("api_token")
    if not all(isinstance(v, str) and re.fullmatch(r"[!-~]+", v) for v in (name, token)) or ":" in name:
        raise WiGLEError("A WiGLE API name and token are required.")

    response = requests.get(
        API_URL,
        params={"netid": bssid, "resultsPerPage": 1},
        auth=(name, token),
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code in (401, 403):
        raise WiGLEError("WiGLE denied access. Check the API name, token and account permissions.")
    if response.status_code == 402:
        raise WiGLEError("Insufficient WiGLE account balance for this query.")
    if response.status_code == 429:
        raise WiGLEError("WiGLE query limit reached. Try again later.")
    if response.status_code != 200:
        raise WiGLEError(f"WiGLE returned HTTP {response.status_code}.")
    data = response.json()
    if not isinstance(data, dict) or data.get("success") is not True or not isinstance(data.get("results"), list):
        raise WiGLEError("WiGLE returned an unsuccessful or invalid search response.")
    if not data["results"]:
        return None
    network = data["results"][0]
    if not isinstance(network, dict) or _bssid(network.get("netid")) != bssid:
        raise WiGLEError("WiGLE did not return the requested BSSID.")
    return network


def _add_location(event, attribute, network):
    location = MISPObject("geolocation")
    location.comment = "Estimated Wi-Fi access point location from WiGLE."
    lat, lon = network.get("trilat"), network.get("trilong")
    if type(lat) in (int, float) and type(lon) in (int, float) and -90 <= lat <= 90 and -180 <= lon <= 180:
        location.add_attribute("latitude", value=lat, to_ids=False)
        location.add_attribute("longitude", value=lon, to_ids=False)
    for field in ("city", "region", "country"):
        value = network.get(field)
        if isinstance(value, str) and value.strip():
            value = value.strip()
            relation = "countrycode" if field == "country" and re.fullmatch("[a-zA-Z]{2}", value) else field
            location.add_attribute(relation, value=value.upper() if relation == "countrycode" else value, to_ids=False)
    if location.attributes:
        set_observation_window(location, first=network.get("firsttime"), last=network.get("lasttime"))
        location.add_reference(attribute.uuid, "locates")
        event.add_object(location)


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
        ):
            raise WiGLEError("A mac-address attribute with a UUID is required.")
        UUID(attribute["uuid"])
        bssid = _bssid(attribute["value"])
        if not bssid:
            raise WiGLEError("A complete Wi-Fi BSSID is required.")
        event = MISPEvent()
        source = event.add_attribute(**attribute)
        network = _lookup(bssid, request.get("config", {}))
        if network:
            _add_location(event, source, network)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except WiGLEError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "WiGLE request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid WiGLE lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
