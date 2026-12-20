import json

import requests
from pymisp import MISPAttribute, MISPEvent, MISPObject

from . import check_input_attribute, standard_error_message

mispattributes = {
    "topics": ["Geolocation and mapping", "Network infrastructure", "Routing and ASN"],
    "input": ["ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["asn", "geolocation", "ip2location-io-ip"],
    "analyst_data": False,
}
moduleinfo = {
    "version": 2,
    "author": "IP2Location.io",
    "description": (
        "An expansion module to query IP2Location.io to gather geolocation, ASN and proxy information on a given IP"
        " address."
    ),
    "module-type": ["expansion", "hover"],
    "name": "IP2Location.io Lookup",
    "logo": "ip2locationio.png",
    "requirements": ["An IP2Location.io API key"],
    "features": (
        "The module takes an IP address attribute as input and queries the [IP2Location.io"
        " API](https://www.ip2location.io/ip2location-documentation). The API key is sent in the Authorization header"
        " as a Bearer token.\n\nIt returns a geolocation object, an asn object when the API returns an ASN, and an"
        " ip2location-io-ip object with the IP address and every field the API returns for the key's plan: country,"
        " region, city, coordinates, ZIP code, time zone, ASN and AS name, the is_proxy flag, and on paid plans the"
        " ISP, domain, usage type and address type. On the Security plan it also adds the fraud score and the proxy"
        " details: proxy type, provider, threat, last seen, and the VPN, Tor, data center, public proxy, web proxy,"
        " crawler, residential proxy and other flags. Fields the plan does not return, and fields returned as `-`,"
        " are left out.\n\nOn the Free and Starter plans, is_proxy detects public proxies, web proxies and Tor. VPN"
        " and other proxy types need a higher plan. Refer to the [pricing page](https://www.ip2location.io/pricing)"
        " for the data available on each plan."
    ),
    "references": ["https://www.ip2location.io/ip2location-documentation", "https://www.ip2location.io/pricing"],
    "input": "IP address attribute (ip-src or ip-dst).",
    "output": (
        "A geolocation object, an asn object, and an ip2location-io-ip object with the geolocation, ASN, ISP and"
        " proxy information returned by the IP2Location.io API for the key's plan."
    ),
}
moduleconfig = ["key"]

API_URL = "https://api.ip2location.io/"
TIMEOUT = 10

# The ip2location-io-ip template (MISP/misp-objects), described here for PyMISP releases that do not ship it yet:
# MISP refuses to create an object without its meta-category and template UUID.
IP2LOCATION_IO_IP_TEMPLATE = {
    "uuid": "cf17bb8e-6214-45b1-a55b-cb7824da934b",
    "version": 1,
    "meta-category": "network",
    "description": (
        "IP address information from IP2Location.io: country, region, city, coordinates, ZIP code, time zone, ASN"
        " and AS name, ISP, domain, usage type, address type and an is_proxy flag. The Security plan adds the proxy"
        " detail (type, provider, threat, last seen and VPN, Tor, data center, residential and other flags) and a"
        " fraud score."
    ),
}

_GEOLOCATION_OBJECT_MAPPING = (
    ("country_code", "countrycode"),
    ("country_name", "country"),
    ("region_name", "region"),
    ("city_name", "city"),
    ("zip_code", "zipcode"),
    ("latitude", "latitude"),
    ("longitude", "longitude"),
)

# Top-level response fields mapped to ip2location-io-ip relations: (field, relation, attribute type).
_IP2LOCATION_IO_IP_MAPPING = (
    ("country_code", "country-code", "text"),
    ("country_name", "country-name", "text"),
    ("region_name", "region-name", "text"),
    ("city_name", "city-name", "text"),
    ("zip_code", "zip-code", "text"),
    ("latitude", "latitude", "float"),
    ("longitude", "longitude", "float"),
    ("time_zone", "time-zone", "text"),
    ("asn", "asn", "AS"),
    ("as", "as-name", "text"),
    ("isp", "isp", "text"),
    ("domain", "domain", "domain"),
    ("usage_type", "usage-type", "text"),
    ("address_type", "address-type", "text"),
    ("is_proxy", "is-proxy", "boolean"),
    ("fraud_score", "fraud-score", "integer"),
)

# Fields of the proxy object, returned on the Security plan only.
_PROXY_MAPPING = (
    ("proxy_type", "proxy-type", "text"),
    ("provider", "proxy-provider", "text"),
    ("threat", "proxy-threat", "text"),
    ("last_seen", "proxy-last-seen", "counter"),
    ("is_vpn", "is-vpn", "boolean"),
    ("is_tor", "is-tor", "boolean"),
    ("is_data_center", "is-data-center", "boolean"),
    ("is_public_proxy", "is-public-proxy", "boolean"),
    ("is_web_proxy", "is-web-proxy", "boolean"),
    ("is_web_crawler", "is-web-crawler", "boolean"),
    ("is_ai_crawler", "is-ai-crawler", "boolean"),
    ("is_residential_proxy", "is-residential-proxy", "boolean"),
    ("is_consumer_privacy_network", "is-consumer-privacy-network", "boolean"),
    ("is_enterprise_private_network", "is-enterprise-private-network", "boolean"),
    ("is_spammer", "is-spammer", "boolean"),
    ("is_scanner", "is-scanner", "boolean"),
    ("is_botnet", "is-botnet", "boolean"),
    ("is_bogon", "is-bogon", "boolean"),
)


class IP2LocationIOError(Exception):
    """A lookup failed with a message that can be shown to the MISP user."""


def _value(data, field, attribute_type):
    """The field's value if the response holds a usable one, else None. Missing fields and `-` are left out."""
    value = data.get(field)
    if value is None:
        return None
    if attribute_type == "boolean":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in ("true", "false"):
            return value.strip().lower() == "true"
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    if isinstance(value, str):
        value = value.strip()
        if value in ("", "-"):
            return None
    if attribute_type == "AS":
        number = str(value)[2:] if str(value).upper().startswith("AS") else str(value)
        return f"AS{number}" if number.isdigit() else None
    if attribute_type in ("integer", "counter"):
        try:
            return int(value)
        except (TypeError, ValueError):
            return None
    if attribute_type == "float":
        try:
            float(value)
        except (TypeError, ValueError):
            return None
    return value


def lookup(ip, api_key):
    headers = {"Accept": "application/json", "Authorization": f"Bearer {api_key}"}
    try:
        response = requests.get(API_URL, params={"ip": ip}, headers=headers, timeout=TIMEOUT)
    except requests.RequestException as e:
        raise IP2LocationIOError(f"Could not reach the IP2Location.io API: {e}")
    try:
        data = response.json()
    except ValueError:
        data = None
    if response.status_code != 200:
        error = data.get("error") if isinstance(data, dict) else None
        message = error.get("error_message") if isinstance(error, dict) else None
        raise IP2LocationIOError(
            f"Error while querying ip2location.io - {response.status_code}: {message or response.reason}"
        )
    if not isinstance(data, dict):
        raise IP2LocationIOError("The IP2Location.io API returned a response that is not a JSON object.")
    if isinstance(data.get("error"), dict):
        raise IP2LocationIOError(f"Error while querying ip2location.io: {data['error'].get('error_message')}")
    return data


def _add_ip2location_io_ip(misp_event, input_attribute, ip, data):
    intelligence = MISPObject("ip2location-io-ip")
    if getattr(intelligence, "template_uuid", None) is None:
        intelligence.template_uuid = IP2LOCATION_IO_IP_TEMPLATE["uuid"]
        intelligence.template_version = IP2LOCATION_IO_IP_TEMPLATE["version"]
        intelligence.description = IP2LOCATION_IO_IP_TEMPLATE["description"]
        setattr(intelligence, "meta-category", IP2LOCATION_IO_IP_TEMPLATE["meta-category"])
    intelligence.add_attribute("ip", ip, type="ip-src")
    # Only the IP address correlates: the other fields are shared by many unrelated addresses.
    for field, relation, attribute_type in _IP2LOCATION_IO_IP_MAPPING:
        if (value := _value(data, field, attribute_type)) is not None:
            intelligence.add_attribute(relation, value, type=attribute_type, disable_correlation=True)
    proxy = data.get("proxy") if isinstance(data.get("proxy"), dict) else {}
    for field, relation, attribute_type in _PROXY_MAPPING:
        if (value := _value(proxy, field, attribute_type)) is not None:
            intelligence.add_attribute(relation, value, type=attribute_type, disable_correlation=True)
    intelligence.add_reference(input_attribute.uuid, "describes")
    misp_event.add_object(intelligence)


def build_results(attribute, data):
    misp_event = MISPEvent()
    input_attribute = MISPAttribute()
    input_attribute.from_dict(**attribute)
    misp_event.add_attribute(**input_attribute)

    # Parse the geolocation information related to the IP address
    geolocation = MISPObject("geolocation")
    for field, relation in _GEOLOCATION_OBJECT_MAPPING:
        if (value := _value(data, field, "float" if field in ("latitude", "longitude") else "text")) is not None:
            geolocation.add_attribute(relation, value)
    if geolocation.attributes:
        geolocation.add_reference(input_attribute.uuid, "locates")
        misp_event.add_object(geolocation)

    # Parse the autonomous system
    if (number := _value(data, "asn", "AS")) is not None:
        asn = MISPObject("asn")
        asn.add_attribute("asn", number)
        if (name := _value(data, "as", "text")) is not None:
            asn.add_attribute("description", name)
        asn.add_reference(input_attribute.uuid, "includes")
        misp_event.add_object(asn)

    # Parse the full IP2Location.io result into the ip2location-io-ip object
    ip = _value(data, "ip", "text") or str(attribute["value"]).strip()
    _add_ip2location_io_ip(misp_event, input_attribute, ip, data)

    event = json.loads(misp_event.to_json())
    return {"results": {key: event[key] for key in ("Attribute", "Object") if event.get(key)}}


def handler(q=False):
    # Input checks
    if q is False:
        return False
    request = json.loads(q)
    if not request.get("attribute") or not check_input_attribute(request["attribute"]):
        return {"error": f"{standard_error_message}, which should contain at least a type, a value and an uuid."}
    attribute = request["attribute"]
    if attribute.get("type") not in mispattributes["input"]:
        return {"error": "Wrong input attribute type."}
    if not request.get("config"):
        return {"error": "Missing ip2locationio config."}
    api_key = str(request["config"].get("key") or "").strip()
    if not api_key:
        return {"error": "Missing ip2locationio API key."}

    # Query ip2location.io
    try:
        iplio_result = lookup(str(attribute["value"]).strip(), api_key)
    except IP2LocationIOError as e:
        return {"error": str(e)}

    # Check if the IP address is not reserved for special use
    if "" in iplio_result and iplio_result[""] == "RSV":
        return {"error": "The IP address is reserved for special use"}
    if iplio_result.get("is_bogon") is True or (
        isinstance(iplio_result.get("proxy"), dict) and iplio_result["proxy"].get("is_bogon") is True
    ):
        return {"error": "The IP address is reserved for special use"}

    return build_results(attribute, iplio_result)


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
