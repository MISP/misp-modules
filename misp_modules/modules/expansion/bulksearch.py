import json

import requests
from pymisp import MISPAttribute, MISPEvent, MISPObject

from . import check_input_attribute, checking_error, standard_error_message

misperrors = {"error": "Error"}
mispattributes = {
    "topics": ["Domains and WHOIS"],
    "input": ["domain", "hostname"],
    "format": "misp_standard",
    "output": ["text"],
    "objects": ["whois"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1",
    "author": "BulkSearch",
    "description": (
        "An expansion module for the BulkSearch API (https://bulksearch.domains). It returns the WHOIS or RDAP"
        " registration of a domain."
    ),
    "module-type": ["expansion", "hover"],
    "name": "BulkSearch WHOIS Lookup",
    "logo": "",
    "requirements": ["A BulkSearch API key (free at https://bulksearch.domains/account with 1,000 lookups a month)."],
    "features": (
        "The module takes a domain or a hostname and queries the /v1/domain endpoint of the BulkSearch API. A"
        " hostname is looked up as its registrable domain.\n\nThe response is mapped to a whois object (registrar,"
        " creation, update and expiry dates, nameservers and the registrant contact where the registry publishes"
        " it). The text attribute of the object has the state of the domain, its registry status codes and when"
        " the registry was last asked.\n\nThe answers come from a database. When it holds no"
        " recent registry answer for the domain, a lookup is queued and the module says so: query again after a few"
        " minutes."
    ),
    "references": ["https://bulksearch.domains/docs", "https://api.bulksearch.domains/openapi.json"],
    "input": "A domain or a hostname.",
    "output": "A whois object describing the registration of the domain.",
}

# config fields that your code expects from the site admin
moduleconfig = ["apikey"]

API_URL = "https://api.bulksearch.domains/v1/domain"
API_TIMEOUT = 30


def _lookup(apikey, domain):
    headers = {"Authorization": f"Bearer {apikey}", "Accept": "application/json", "User-Agent": "misp-modules"}
    try:
        response = requests.get(API_URL, params={"domain": domain}, headers=headers, timeout=API_TIMEOUT)
    except requests.exceptions.RequestException as e:
        return None, f"Error while querying the BulkSearch API: {e}"
    if response.status_code == 400:
        return None, f"{domain} is not a domain name the BulkSearch API can look up."
    if response.status_code in (401, 403):
        return None, f"The BulkSearch API rejected the key (HTTP {response.status_code})."
    if response.status_code == 429:
        return None, "BulkSearch API quota or rate limit reached (HTTP 429)."
    if response.status_code != 200:
        return None, f"Error while querying the BulkSearch API: HTTP {response.status_code}"
    try:
        data = response.json()
    except ValueError:
        return None, "Invalid JSON received from the BulkSearch API"
    if not isinstance(data, dict):
        return None, "Unexpected response from the BulkSearch API"
    return data, None


def _summary(data, registry):
    lines = []
    if data.get("state"):
        lines.append(f"State: {data['state'].replace('_', ' ')}")
    if data.get("release_estimate"):
        lines.append(f"Can be registered again from: {data['release_estimate']} (estimate)")
    if registry.get("statuses"):
        lines.append(f"Registry status: {', '.join(registry['statuses'])}")
    if registry.get("checked_at"):
        outdated = "" if registry.get("fresh") else " (outdated, query again in a few minutes)"
        lines.append(f"Registry asked: {registry['checked_at']}{outdated}")
    return "\n".join(lines)


def _whois_object(data, registry):
    whois_object = MISPObject("whois")
    whois_object.add_attribute("domain", data["domain"])
    registrar = registry.get("registrar") or {}
    registrant = ((registry.get("contacts") or {}).get("registrant") or [{}])[0]
    for relation, value in (
        ("registrar", registrar.get("name")),
        ("creation-date", registry.get("created")),
        ("modification-date", registry.get("updated")),
        ("expiration-date", registry.get("expires")),
        ("registrant-name", registrant.get("name")),
        ("registrant-org", registrant.get("organization")),
        ("registrant-email", registrant.get("email")),
        ("registrant-phone", (registrant.get("phone") or "").removeprefix("tel:")),
    ):
        if value:
            whois_object.add_attribute(relation, value)
    for nameserver in registry.get("nameservers") or []:
        whois_object.add_attribute("nameserver", nameserver.rstrip(".").lower())
    summary = _summary(data, registry)
    if summary:
        whois_object.add_attribute("text", summary, disable_correlation=True)
    return whois_object


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    apikey = (request.get("config") or {}).get("apikey")
    if not apikey:
        misperrors["error"] = "A BulkSearch API key is required."
        return misperrors
    attribute = request.get("attribute")
    if not attribute or not check_input_attribute(attribute):
        return {"error": f"{standard_error_message}, {checking_error}."}
    if attribute["type"] not in mispattributes["input"]:
        return {"error": "Unsupported attribute type (expected domain or hostname)."}

    domain = attribute["value"].strip().lower().rstrip(".")
    data, error = _lookup(apikey, domain)
    if error:
        misperrors["error"] = error
        return misperrors
    registry = data.get("registry")
    if not registry or not registry.get("found"):
        if data.get("status") == "available":
            return {"error": f"{data['domain']} is not registered."}
        if data.get("lookup_queued"):
            return {"error": f"No registry answer for {domain} yet. A lookup is queued, query again in a few minutes."}
        return {"error": f"The BulkSearch API has no registration data for {domain}."}

    misp_event = MISPEvent()
    misp_attribute = MISPAttribute()
    misp_attribute.from_dict(**attribute)
    misp_event.add_attribute(**misp_attribute)
    whois_object = _whois_object(data, registry)
    whois_object.add_reference(misp_attribute.uuid, "characterizes")
    misp_event.add_object(whois_object)
    event = json.loads(misp_event.to_json())
    return {"results": {key: event[key] for key in ("Attribute", "Object") if key in event}}


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
