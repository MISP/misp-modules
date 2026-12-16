import json
import re
from datetime import datetime, timezone
from importlib import resources

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from . import check_input_attribute

ENDPOINT = "https://api.hudsonrock.com/json/v3/search-by-domain/overview"
REFERENCE = "https://docs.hudsonrock.com/reference/domains-overview"
SOURCE = "Hudson Rock Cavalier"
TEMPLATE_NAME = "domain-infostealer-exposure"
TEMPLATE = json.loads(
    resources.files("misp_modules").joinpath("data", TEMPLATE_NAME, "definition.json").read_text(encoding="utf-8")
)
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
COUNT_FIELDS = ("compromised_employees", "compromised_users")
DATE_FIELDS = ("last_employee_compromised", "last_employee_uploaded", "last_user_compromised", "last_user_uploaded")

mispattributes = {
    "topics": ["Data breaches and exposure"],
    "input": ["domain"],
    "format": "misp_standard",
    "output": [],
    "objects": ["domain-infostealer-exposure"],
    "analyst_data": False,
}
moduleconfig = {
    "api_key": "Required Cavalier API key with search-by-domain permission.",
    "allowed_domains": "Comma-separated list of organization-owned root domains eligible for lookups.",
}
moduleinfo = {
    "version": "1",
    "author": "Alexandre Dulaunoy",
    "name": "Hudson Rock Cavalier Domain Overview",
    "description": "Retrieve aggregate infostealer exposure counts and dates for an organization domain.",
    "module-type": ["expansion"],
    "data-source": "external",
    "requirements": ["requests", "Cavalier API key"],
    "features": (
        "Looks up one allowlisted domain with the Cavalier Domains Overview API. Returns employee and end-user"
        " counts plus compromise and upload dates in a domain-infostealer-exposure object."
    ),
    "references": [REFERENCE],
    "input": "A domain attribute that matches an organization-owned root domain in allowed_domains.",
    "output": "A template-backed domain-infostealer-exposure object linked to the source attribute.",
}


class CavalierError(ValueError):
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


def _allowed_domains(value):
    if not isinstance(value, str) or not value.strip():
        raise CavalierError("Configure allowed_domains with the organization-owned root domains.")
    domains = {_domain(domain) for domain in value.split(",") if domain.strip()}
    if not domains or None in domains:
        raise CavalierError("allowed_domains must contain valid comma-separated domain names.")
    return domains


def _lookup(domain, api_key):
    try:
        response = requests.post(
            ENDPOINT,
            headers={"api-key": api_key},
            json={"domains": [domain]},
            timeout=(5, 25),
            allow_redirects=False,
        )
    except requests.RequestException:
        raise CavalierError("The Cavalier request failed or timed out.") from None
    if response.status_code != 200:
        hint = {
            401: " Check the API key.",
            403: " Check the key's search-by-domain permission.",
            429: " The API rate limit was reached.",
        }.get(response.status_code, "")
        raise CavalierError(f"Cavalier returned HTTP {response.status_code}.{hint}")
    try:
        payload = response.json()
    except ValueError:
        raise CavalierError("Cavalier returned invalid JSON.") from None
    rows = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise CavalierError("Cavalier returned an invalid domain overview.")
    matches = [row for row in rows if isinstance(row, dict) and _domain(row.get("domain")) == domain]
    if not matches:
        raise CavalierError("Cavalier returned no overview for this domain.")
    if len(matches) != 1:
        raise CavalierError("Cavalier returned multiple overviews for this domain.")
    return matches[0]


def _count(value):
    if type(value) is int and value >= 0:
        return value
    if type(value) is float and value >= 0 and value.is_integer():
        return int(value)
    raise CavalierError("Cavalier returned an invalid aggregate count.")


def _date(value):
    if isinstance(value, str):
        try:
            timestamp = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        except ValueError:
            timestamp = None
        if timestamp is not None and timestamp.tzinfo is not None:
            return timestamp.astimezone(timezone.utc)
    raise CavalierError("Cavalier returned an invalid aggregate date.")


def _exposure_object(domain, source_uuid, row):
    # Copy only the documented aggregate fields, even if the API also returns record-level data.
    statistics = {field: _count(row[field]) for field in COUNT_FIELDS if row.get(field) is not None}
    statistics.update({field: _date(row[field]) for field in DATE_FIELDS if row.get(field) is not None})
    if not statistics:
        raise CavalierError("Cavalier returned no aggregate statistics for this domain.")
    obj = MISPObject(TEMPLATE_NAME, strict=True, misp_objects_template_custom=TEMPLATE)
    obj.add_attribute("domain", value=domain, to_ids=False)
    obj.add_attribute("source", value=SOURCE, to_ids=False)
    obj.add_attribute("reference", value=REFERENCE, to_ids=False)
    for field, value in statistics.items():
        obj.add_attribute(field.replace("_", "-"), value=value, to_ids=False)
    obj.add_reference(source_uuid, "describes")
    return obj


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or not attribute["uuid"]:
            raise CavalierError("An attribute containing type, value and uuid is required.")
        if attribute["type"] != "domain":
            raise CavalierError("A domain attribute is required.")
        domain = _domain(attribute["value"])
        if domain is None:
            raise CavalierError("A valid domain name is required.")
        config = request.get("config")
        api_key = config.get("api_key") if isinstance(config, dict) else None
        if not isinstance(api_key, str) or not api_key.strip():
            raise CavalierError("Configure a Cavalier API key.")
        if domain not in _allowed_domains(config.get("allowed_domains")):
            raise CavalierError("The domain is not in allowed_domains.")
        event = MISPEvent()
        event.add_attribute(**attribute)
        row = _lookup(domain, api_key.strip())
        event.add_object(_exposure_object(domain, attribute["uuid"], row))
        result = json.loads(event.to_json())
        return {"results": {key: result[key] for key in ("Attribute", "Object")}}
    except CavalierError as exc:
        return {"error": str(exc)}
    except (ValueError, TypeError, OverflowError, PyMISPError):
        return {"error": "Invalid Cavalier expansion request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
