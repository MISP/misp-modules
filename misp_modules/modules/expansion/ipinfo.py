import ipaddress
import json
import re

import requests
from pymisp import MISPAttribute, MISPEvent, MISPObject

from . import check_input_attribute, standard_error_message

mispattributes = {
    "topics": ["Geolocation and mapping", "Network infrastructure", "Routing and ASN"],
    "input": ["ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "asn", "domain-ip", "geolocation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": 3,
    "author": "Christian Studer",
    "description": "An expansion module to query IPinfo for geolocation, ASN and contextual IP intelligence.",
    "module-type": ["expansion", "hover"],
    "name": "IPInfo.io Lookup",
    "logo": "ipinfo.png",
    "requirements": ["An IPinfo token for the selected API"],
    "features": (
        "IP address data powered by [IPinfo](https://ipinfo.io). The module accepts an IP address attribute and"
        " returns geolocation, ASN and related domain information when available.\n\n"
        "Set `api` to `lite` for the unlimited free country/continent and basic ASN API, or `lookup` for the paid"
        " Core/Plus API with city-level geolocation and network intelligence. `legacy` (the default when unset)"
        " preserves existing configurations using ipinfo.io. Tokens must match the selected API subscription."
        " Lite does not include city, coordinates, postal code, hostname or timezone.\n\n"
        "Privacy/anonymous flags, abuse contacts, company, carrier and other contextual fields returned by the"
        " selected plan are preserved in a JSON annotation referencing the input attribute. Explicit false flags"
        " are retained; absent fields do not imply a clean address. Hosted domains included in the response are"
        " added to the domain-ip object. Select `hosted_domains` for the enterprise reverse-IP API with"
        " zero-based `page` (default 0) and `limit` (default 100, maximum 1000). Each mode calls one endpoint."
    ),
    "references": [
        "https://ipinfo.io/developers",
        "https://ipinfo.io/developers/lite-api",
        "https://ipinfo.io/developers/core-api",
        "https://ipinfo.io/developers/plus-api",
        "https://ipinfo.io/developers/hosted-domains",
    ],
    "input": "IP address attribute (ip-src or ip-dst).",
    "output": "geolocation, asn and domain-ip objects, plus a referenced annotation for contextual IPinfo data.",
}
moduleconfig = ["token", "api", "page", "limit"]

_API_URLS = {
    "legacy": "https://ipinfo.io/{ip}/json",
    "lite": "https://api.ipinfo.io/lite/{ip}",
    "lookup": "https://api.ipinfo.io/lookup/{ip}",
    "hosted_domains": "https://ipinfo.io/domains/{ip}",
}
_GEOLOCATION_OBJECT_MAPPING = {
    "city": "city",
    "postal": "zipcode",
    "region": "region",
    "country": "countrycode",
}
_CONTEXT_FIELDS = (
    "privacy",
    "anonymous",
    "abuse",
    "company",
    "carrier",
    "mobile",
    "place",
    "is_anonymous",
    "is_anycast",
    "is_hosting",
    "is_mobile",
    "is_satellite",
    "is_place",
    "timezone",
    "continent",
    "continent_code",
    "as_domain",
)


def _add_attributes(misp_object, data, mapping):
    for field, relation in mapping.items():
        value = data.get(field)
        if value is not None and value != "":
            misp_object.add_attribute(relation, value, to_ids=False)


def _build_results(attribute, ip, data, api):
    misp_event = MISPEvent()
    input_attribute = MISPAttribute()
    input_attribute.from_dict(**attribute)
    misp_event.add_attribute(**input_attribute)

    geolocation = MISPObject("geolocation")
    geo = data.get("geo") or {}
    if api == "lookup":
        _add_attributes(
            geolocation,
            geo,
            {
                "city": "city",
                "postal_code": "zipcode",
                "region": "region",
                "country_code": "countrycode",
                "country": "country",
                "latitude": "latitude",
                "longitude": "longitude",
                "radius": "accuracy-radius",
            },
        )
    elif api == "lite":
        _add_attributes(geolocation, data, {"country_code": "countrycode", "country": "country"})
    else:
        _add_attributes(geolocation, data, _GEOLOCATION_OBJECT_MAPPING)
        loc = data.get("loc")
        if isinstance(loc, str) and len(coordinates := loc.split(",")) == 2:
            _add_attributes(
                geolocation,
                dict(zip(("latitude", "longitude"), coordinates)),
                {
                    "latitude": "latitude",
                    "longitude": "longitude",
                },
            )
    if geolocation.attributes:
        geolocation.add_reference(input_attribute.uuid, "locates")
        misp_event.add_object(geolocation)

    domain_ip = MISPObject("domain-ip")
    _add_attributes(domain_ip, data, {"hostname": "hostname"})
    domains = data.get("domains") or {}
    if isinstance(domains, dict):
        for domain in dict.fromkeys(domains.get("domains") or []):
            if domain:
                domain_ip.add_attribute("domain", domain, to_ids=False)
    if domain_ip.attributes:
        domain_ip.add_attribute("ip", ip, to_ids=False)
        domain_ip.add_reference(input_attribute.uuid, "resolves")
        misp_event.add_object(domain_ip)

    as_info = data.get("as") if api == "lookup" else data.get("asn")
    if isinstance(as_info, str):  # Lite uses a flat ASN string.
        as_info = {"asn": as_info, "name": data.get("as_name")}
    if not as_info and data.get("org"):
        number, _, description = data["org"].partition(" ")
        as_info = {"asn": number, "name": description}
    if isinstance(as_info, dict) and as_info.get("asn"):
        asn = MISPObject("asn")
        _add_attributes(asn, as_info, {"asn": "asn", "name": "description", "route": "subnet-announced"})
        asn.add_reference(input_attribute.uuid, "includes")
        misp_event.add_object(asn)

    # Retain provider context without inventing relations absent from the installed object templates.
    context = {key: data[key] for key in _CONTEXT_FIELDS if data.get(key) is not None}
    if isinstance(as_info, dict):
        extra_as = {key: as_info[key] for key in ("domain", "type", "last_changed") if key in as_info}
        if extra_as:
            context["as"] = extra_as
    extra_geo = {
        key: geo[key]
        for key in ("timezone", "continent", "continent_code", "region_code", "dma_code", "geoname_id", "last_changed")
        if key in geo
    }
    if extra_geo:
        context["geo"] = extra_geo
    if isinstance(domains, dict) and domains.get("total") is not None:
        context["hosted_domains_total"] = domains["total"]
    if api == "hosted_domains":
        context["hosted_domains_page"] = domains["page"]
        context["hosted_domains_returned"] = len(domains["domains"])
    if context:
        annotation = MISPObject("annotation")
        annotation.add_attribute("type", "IPinfo context", to_ids=False, disable_correlation=True)
        annotation.add_attribute("format", "json", to_ids=False, disable_correlation=True)
        annotation.add_attribute(
            "text", json.dumps(context, indent=2, sort_keys=True), to_ids=False, disable_correlation=True
        )
        annotation.add_attribute("ref", "https://ipinfo.io", to_ids=False, disable_correlation=True)
        annotation.add_reference(input_attribute.uuid, "annotates")
        misp_event.add_object(annotation)

    event = json.loads(misp_event.to_json())
    return {"results": {key: event[key] for key in ("Attribute", "Object") if event.get(key)}}


def _hosted_domains_options(config):
    options = {}
    for key, default, minimum, maximum in (("page", 0, 0, 999), ("limit", 100, 1, 1000)):
        value = config.get(key)
        if value is None or value == "":
            value = default
        if not re.fullmatch(r"[0-9]{1,4}", str(value)) or not minimum <= int(value) <= maximum:
            raise ValueError(f"IPinfo Hosted Domains {key} must be an integer from {minimum} to {maximum}.")
        options[key] = int(value)
    return options


def _hosted_domains_data(data, ip, options):
    rows = data.get("domains")
    if str(ipaddress.ip_address(data.get("ip", ""))) != ip or not isinstance(rows, list):
        raise ValueError("Invalid IPinfo Hosted Domains response.")
    page, limit = options["page"], options["limit"]
    if data.get("page", page) != page:
        raise ValueError("IPinfo returned a different Hosted Domains page.")
    entries = []
    for value in rows[:limit]:
        if not isinstance(value, str):
            raise ValueError("Invalid domain in IPinfo Hosted Domains response.")
        name = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
        if len(name) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in name.split(".")
        ):
            raise ValueError("Invalid domain in IPinfo Hosted Domains response.")
        entries.append(name)
    total = data.get("total")
    if type(total) is not int or total < 0:
        raise ValueError("Invalid result count in IPinfo Hosted Domains response.")
    return {"domains": {"domains": list(dict.fromkeys(entries)), "total": total, "page": page}}


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    attribute = request.get("attribute")
    if not attribute or not check_input_attribute(attribute):
        return {"error": f"{standard_error_message}, which should contain at least a type, a value and an uuid."}
    if attribute["type"] not in mispattributes["input"]:
        return {"error": "Wrong input attribute type."}
    if not request.get("config"):
        return {"error": "Missing ipinfo config."}
    token = (request["config"].get("token") or "").strip()
    if not token:
        return {"error": "Missing ipinfo token."}
    api = (request["config"].get("api") or "legacy").strip().lower()
    if api not in _API_URLS:
        return {"error": "Invalid ipinfo api: choose legacy, lite, lookup or hosted_domains."}
    try:
        address = ipaddress.ip_address(attribute["value"].strip())
        if getattr(address, "scope_id", None):
            raise ValueError("Scoped IPv6 address")
        ip = str(address)
    except (ValueError, AttributeError):
        return {"error": "The attribute value must be a valid IPv4 or IPv6 address."}

    extra_request_options = {}
    if api == "hosted_domains":
        try:
            page_options = _hosted_domains_options(request["config"])
        except ValueError as exc:
            return {"error": str(exc)}
        extra_request_options = {"params": page_options, "allow_redirects": False}
    try:
        response = requests.get(
            _API_URLS[api].format(ip=ip),
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=10,
            **extra_request_options,
        )
    except requests.RequestException:
        # Exception messages may contain request credentials; return a bounded message instead.
        return {"error": "Could not reach the IPinfo API."}
    if response.status_code != 200:
        return {"error": f"Error while querying ipinfo.io - HTTP {response.status_code}."}
    try:
        data = response.json()
    except ValueError:
        return {"error": "The IPinfo API returned invalid JSON."}
    if not isinstance(data, dict):
        return {"error": "The IPinfo API returned an unexpected response."}
    if data.get("error"):
        return {"error": "The IPinfo API returned an error; check your token and selected API."}
    if data.get("bogon"):
        return {"error": "The IP address is reserved for special use"}
    if api == "hosted_domains":
        try:
            data = _hosted_domains_data(data, ip, page_options)
        except (ValueError, TypeError):
            return {"error": "The IPinfo Hosted Domains API returned an unexpected response."}
    return _build_results(attribute, ip, data, api)


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
