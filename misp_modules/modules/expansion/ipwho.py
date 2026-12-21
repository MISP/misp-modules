import json
from ipaddress import ip_address
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.ipwho.org/ip/"
mispattributes = {
    "topics": ["Geolocation and mapping", "Network infrastructure", "Routing and ASN"],
    "input": ["ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "asn", "geolocation"],
    "analyst_data": False,
}
moduleconfig = {
    "apikey": "IPWho.org API key. Required. Get a key at https://www.ipwho.org.",
}
moduleinfo = {
    "version": "1.0",
    "author": "IPWho.org",
    "name": "IPWho.org Lookup",
    "description": "Retrieve IPWho.org location and network data for one public IPv4 or IPv6 address.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "An IPWho.org API key"],
    "features": (
        "Sends one public unicast address to the [IPWho.org API](https://www.ipwho.org/docs) and returns location and"
        " network data only: country, region, city, postal code and coordinates in a geolocation object, and the"
        " AS number, AS name and the ISP or organisation in an asn object. The API key is sent in the `X-API-Key`"
        " header, never in the URL. Private, loopback, link-local and multicast addresses are not submitted. An IP"
        " location is an estimate, and a field the API has no value for is left out. The ISP or organisation is only"
        " returned together with an AS number. The module does not return the API's security fields."
    ),
    "references": ["https://www.ipwho.org/docs"],
    "input": "ip-src, ip-dst",
    "output": (
        "A geolocation object with the estimated country, region, city, postal code and coordinate pair, and an asn"
        " object with the AS number, AS name and the ISP or organisation."
    ),
}


def _text(data, key):
    """The stripped string for key if the response holds a usable one, else None."""
    item = data.get(key) if isinstance(data, dict) else None
    if isinstance(item, str) and item.strip():
        return item.strip()
    return None


def _asn(connection):
    """The AS number as AS<number>, from the API's numeric asn_number, else None."""
    number = connection.get("asn_number") if isinstance(connection, dict) else None
    if type(number) is int and 0 < number < 2**32:
        return f"AS{number}"
    return None


def _geolocation(location):
    obj = MISPObject("geolocation")
    obj.comment = "IPWho.org location estimate"
    for key, relation in (
        ("countryCode", "countrycode"),
        ("country", "country"),
        ("region", "region"),
        ("city", "city"),
    ):
        if item := _text(location, key):
            obj.add_attribute(relation, value=item, to_ids=False)
    lat, lon = location.get("latitude"), location.get("longitude")
    if type(lat) in (float, int) and type(lon) in (float, int) and -90 <= lat <= 90 and -180 <= lon <= 180:
        obj.add_attribute("latitude", value=float(lat), to_ids=False)
        obj.add_attribute("longitude", value=float(lon), to_ids=False)
    if not obj.attributes:
        return None
    # The postal code alone is not a location, so it is only added next to another field.
    if postal := _text(location, "postal_Code"):
        obj.add_attribute("zipcode", value=postal, to_ids=False)
    radius = location.get("accuracy_radius")
    if type(radius) in (float, int) and 0 <= radius <= 20038:  # km: half the Earth's circumference
        obj.add_attribute("accuracy-radius", value=float(radius), to_ids=False)
    return obj


def _asn_object(connection):
    asn = _asn(connection)
    if asn is None:
        return None
    obj = MISPObject("asn")
    obj.comment = "IPWho.org network data"
    obj.add_attribute("asn", value=asn, to_ids=False)
    if name := _text(connection, "asn_org"):
        obj.add_attribute("description", value=name, to_ids=False)
    # The API returns org and isp as separate fields; org is preferred, isp is the fallback.
    if organization := _text(connection, "org") or _text(connection, "isp"):
        obj.add_attribute("organization", value=organization, to_ids=False)
    return obj


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for IPWho.org."}
    apikey = config["apikey"].strip()
    ip = ip_address(value)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if not ip.is_global or ip.is_multicast or getattr(ip, "is_site_local", False) or "%" in value:
        return {"error": "IPWho.org requires a public unicast IP address."}
    response = requests.get(
        API_URL + str(ip),
        headers={"X-API-Key": apikey, "Accept": "application/json"},
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code != 200:
        return {"error": f"IPWho.org returned HTTP {response.status_code}."}
    body = response.json()
    if not isinstance(body, dict) or body.get("success") is not True:
        return {"error": "IPWho.org reported a failed lookup."}
    data = body.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("ip"), str) or ip_address(data["ip"]) != ip:
        return {"error": "IPWho.org did not return the requested IP address."}
    location = data.get("geoLocation") if isinstance(data.get("geoLocation"), dict) else {}
    connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    return [obj for obj in (_geolocation(location), _asn_object(connection)) if obj is not None]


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
        results = _expand(attribute["value"].strip(), request.get("config"))
        if isinstance(results, dict):
            return results
        if not results:
            note = MISPObject("annotation")
            note.add_attribute(
                "text",
                value="IPWho.org returned no usable location or AS number for this address.",
                to_ids=False,
                disable_correlation=True,
            )
            results = [note]
        for result in results:
            set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
            result.add_reference(source.uuid, "locates" if result.name == "geolocation" else "describes")
            event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "IPWho.org request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid IPWho.org request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
