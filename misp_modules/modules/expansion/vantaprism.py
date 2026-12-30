import json
import re
from datetime import datetime, timezone
from importlib import resources

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from . import check_input_attribute

ENDPOINT = "https://api.vantaprism.io/v1/osint/domain"
REFERENCE = "https://docs.vantaprism.io/free-osint-api/overview"
SOURCE = "VantaPrism"
TEMPLATE_NAME = "domain-infostealer-exposure"
TEMPLATE = json.loads(
    resources.files("misp_modules").joinpath("data", TEMPLATE_NAME, "definition.json").read_text(encoding="utf-8")
)
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
HTTP_HINTS = {
    400: " The value was not accepted as a domain name.",
    401: " Check the API key.",
    403: " Check the API key.",
    429: " The API rate limit was reached.",
}

mispattributes = {
    "topics": ["Data breaches and exposure"],
    "input": ["domain", "hostname"],
    "format": "misp_standard",
    "output": [],
    "objects": [TEMPLATE_NAME],
    "analyst_data": False,
}
moduleconfig = {"api_key": "Optional VantaPrism API key. It raises the rate limit; lookups work without one."}
moduleinfo = {
    "version": "1",
    "author": "VantaPrism",
    "name": "VantaPrism Domain Infostealer Exposure",
    "description": "Retrieve infostealer exposure counts and dates for a domain from the free VantaPrism API.",
    "module-type": ["expansion"],
    "logo": "vantaprism.png",
    "data-source": "external",
    "requirements": ["requests"],
    "features": (
        "Looks up one domain with the free VantaPrism API, without an account. Returns the number of infected"
        " computers with employee and end-user logins for the domain, and the latest infection date of each group,"
        " in a domain-infostealer-exposure object."
    ),
    "references": ["https://vantaprism.io", REFERENCE],
    "input": "A domain or hostname attribute. A hostname is looked up as its registrable domain.",
    "output": "A template-backed domain-infostealer-exposure object linked to the source attribute.",
}


class VantaPrismError(ValueError):
    """A diagnostic safe to show without request credentials or provider error bodies."""


def _domain(value):
    if not isinstance(value, str):
        return None
    try:
        domain = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = domain.split(".")
    if len(domain) <= 253 and len(labels) > 1 and not labels[-1].isdigit() and all(map(DNS_LABEL.fullmatch, labels)):
        return domain


def _lookup(domain, api_key):
    headers = {"Accept": "application/json", "User-Agent": "misp-modules"}
    if api_key:
        headers["api-key"] = api_key
    try:
        response = requests.get(
            ENDPOINT, params={"value": domain}, headers=headers, timeout=(5, 25), allow_redirects=False
        )
    except requests.RequestException:
        raise VantaPrismError("The VantaPrism request failed or timed out.") from None
    if response.status_code != 200:
        hint = HTTP_HINTS.get(response.status_code, "")
        raise VantaPrismError(f"VantaPrism returned HTTP {response.status_code}.{hint}")
    try:
        payload = response.json()
    except ValueError:
        raise VantaPrismError("VantaPrism returned invalid JSON.") from None
    if not isinstance(payload, dict) or "data" not in payload:
        raise VantaPrismError("VantaPrism returned an invalid answer.")
    if payload["data"] is None:
        raise VantaPrismError("VantaPrism has no public record for this domain.")
    return payload["data"]


def _count(value):
    if type(value) is int and value >= 0:
        return value
    raise VantaPrismError("VantaPrism returned an invalid count.")


def _date(value):
    # The API gives the day of the infection, without a time.
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise VantaPrismError("VantaPrism returned an invalid date.") from None


def _exposure_object(domain, source_uuid, data):
    # Copy only the aggregate fields: the answer also lists login pages and subdomains.
    totals = data.get("totals") if isinstance(data, dict) else None
    answered = _domain(data.get("domain")) if isinstance(data, dict) else None
    if not isinstance(totals, dict) or answered is None or not f".{domain}".endswith(f".{answered}"):
        raise VantaPrismError("VantaPrism returned an invalid answer.")
    statistics = {
        "compromised-employees": _count(totals.get("employee_machines")),
        "compromised-users": _count(totals.get("user_machines")),
    }
    for relation in ("last-employee-compromised", "last-user-compromised"):
        value = data.get(relation.replace("-", "_"))
        if value is not None:
            statistics[relation] = _date(value)
    obj = MISPObject(TEMPLATE_NAME, strict=True, misp_objects_template_custom=TEMPLATE)
    obj.add_attribute("domain", value=answered, to_ids=False)
    obj.add_attribute("source", value=SOURCE, to_ids=False)
    obj.add_attribute("reference", value=REFERENCE, to_ids=False)
    for relation, value in statistics.items():
        obj.add_attribute(relation, value=value, to_ids=False)
    # The API gives the latest compromise dates but not the first one, so first_seen stays unset.
    dates = [value for value in statistics.values() if isinstance(value, datetime)]
    if dates:
        obj.last_seen = max(dates)
    obj.add_reference(source_uuid, "describes")
    return obj


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or not attribute["uuid"]:
            raise VantaPrismError("An attribute containing type, value and uuid is required.")
        if attribute["type"] not in mispattributes["input"]:
            raise VantaPrismError("A domain or hostname attribute is required.")
        domain = _domain(attribute["value"])
        if domain is None:
            raise VantaPrismError("A valid domain name is required.")
        config = request.get("config")
        api_key = config.get("api_key") if isinstance(config, dict) else None
        api_key = api_key.strip() if isinstance(api_key, str) else None
        event = MISPEvent()
        event.add_attribute(**attribute)
        event.add_object(_exposure_object(domain, attribute["uuid"], _lookup(domain, api_key)))
        result = json.loads(event.to_json())
        return {"results": {key: result[key] for key in ("Attribute", "Object")}}
    except VantaPrismError as exc:
        return {"error": str(exc)}
    except (ValueError, TypeError, OverflowError, PyMISPError):
        return {"error": "Invalid VantaPrism expansion request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
