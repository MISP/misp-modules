"""Common request and object handling for read-only Falcon expansions."""

import json
from uuid import UUID

from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

CONFIG = ["api_id", "apikey"]
LIMIT = 10
INTEL_DOCS = "https://developer.crowdstrike.com/api-reference/collections/intel/"


class FalconError(Exception):
    """A message safe to display in MISP."""


def text(value):
    return value.strip() if isinstance(value, str) else ""


def strings(values):
    if not isinstance(values, list):
        return []
    return list(dict.fromkeys(clean for value in values if (clean := text(value))))


def make_object(template, record, fields, label):
    """Keep the observation window local to the record that supplied the data."""
    obj = MISPObject(template, strict=True)
    obj.comment = f"CrowdStrike Falcon {label}"
    identifier = record.get("id")
    if isinstance(identifier, (str, int)):
        obj.comment += f" ({identifier})"
    first, last = record.get("first_seen"), record.get("last_seen")
    set_observation_window(obj, first, last)
    for relation, value in fields:
        if not isinstance(value, bool):
            value = text(value)
        if value or isinstance(value, bool):
            attr = obj.add_attribute(relation, value=value, to_ids=False)
            set_observation_window(attr, first, last)
    return obj


def resources(response):
    if not isinstance(response, dict) or type(response.get("status_code")) is not int:
        raise FalconError("Invalid Falcon API response.")
    status = response["status_code"]
    if status != 200:
        guidance = {
            401: "Check the OAuth2 client ID and secret.",
            403: "Check the required Falcon read scope and subscription.",
            429: "Rate limit reached. Retry later.",
        }
        raise FalconError(f"Falcon HTTP {status}. {guidance.get(status, 'Check API access and request parameters.')}")
    body = response.get("body")
    if not isinstance(body, dict) or body.get("errors"):
        raise FalconError("Falcon returned an invalid response or reported an API error.")
    # FalconPy can omit empty resources from successful responses.
    if body.keys() <= {"meta", "errors"}:
        return []
    rows = body.get("resources")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise FalconError("Invalid Falcon API resources.")
    return rows


def expand(q, kinds, service, lookup):
    if q is False:
        return False
    try:
        request = json.loads(q)
        source = request["attribute"]
        value = text(source["value"])
        if source["type"] not in kinds or not value or len(value) > 1024 or not isinstance(source["uuid"], str):
            raise ValueError
        UUID(source["uuid"])
        event = MISPEvent()
        original = event.add_attribute(**source)
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Provide a supported MISP attribute with a UUID and a non-empty value (max 1024 characters)."}

    config = request.get("config")
    if not isinstance(config, dict) or not all(text(config.get(key)) for key in CONFIG):
        return {"error": "Configure the Falcon OAuth2 client ID (api_id) and client secret (apikey)."}

    try:
        client = service(client_id=text(config["api_id"]), client_secret=text(config["apikey"]), timeout=15)
        for obj in lookup(client, value, original.uuid):
            event.add_object(obj)
        if not event.objects:
            return {"error": "No matching CrowdStrike Falcon records found."}
        data = json.loads(event.to_json())
        return {"results": {"Attribute": data["Attribute"], "Object": data["Object"]}}
    except FalconError as exc:
        return {"error": str(exc)}
    except Exception:
        # SDK errors and provider responses may contain credentials or tenant data.
        return {"error": "Unable to query or parse Falcon results. Check API access and network connectivity."}
