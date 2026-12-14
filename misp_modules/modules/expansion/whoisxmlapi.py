import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://www.whoisxmlapi.com/whoisserver/WhoisService"
mispattributes = {"input": ["domain"], "format": "misp_standard"}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "WhoisXML API Registration",
    "description": "Retrieve domain registration dates and registrar information from WhoisXML API.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "WhoisXML API Registration credentials"],
    "features": (
        "Sends one normalized domain and the API key in an HTTPS POST body. Uses the registry "
        "record as a fallback for missing fields. Omits contact details and raw WHOIS text. The "
        "lookup consumes provider credits."
    ),
    "references": ["https://whois.whoisxmlapi.com/documentation/making-requests"],
    "input": "domain",
    "output": (
        "Returns a whois object for the matching domain with any available registration, update "
        "and expiry dates and registrar."
    ),
}


def _domain(value):
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    labels = name.split(".")
    if (
        len(labels) < 2
        or len(name) > 253
        or labels[-1].isdigit()
        or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
    ):
        raise ValueError
    return name


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for WhoisXML API Registration."}
    apikey = config["apikey"].strip()
    name = _domain(value)
    response = requests.post(
        API_URL,
        json={"domainName": name, "apiKey": apikey, "outputFormat": "JSON"},
        timeout=(5, 100),
        allow_redirects=False,
    )
    if response.status_code != 200:
        return {"error": f"WhoisXML API Registration returned HTTP {response.status_code}."}
    data = response.json()
    if "ErrorMessage" in data:
        return {"error": "WhoisXML API rejected the lookup."}
    record = data["WhoisRecord"]
    if (
        not isinstance(record, dict)
        or not isinstance(record.get("domainName"), str)
        or _domain(record["domainName"]) != name
    ):
        return {"error": "WhoisXML API returned a different domain."}
    registry = record.get("registryData") or {}
    if not isinstance(registry, dict) or (
        registry.get("domainName")
        and (not isinstance(registry["domainName"], str) or _domain(registry["domainName"]) != name)
    ):
        return {"error": "Mismatched WhoisXML registry record."}
    obj = MISPObject("whois")
    obj.comment = "WhoisXML API"
    registrar = record.get("registrarName") or registry.get("registrarName")
    if isinstance(registrar, str) and registrar.strip():
        obj.add_attribute("registrar", value=registrar.strip(), to_ids=False)
    for field, relation in (
        ("createdDate", "creation-date"),
        ("updatedDate", "modification-date"),
        ("expiresDate", "expiration-date"),
    ):
        timestamp = (
            observation_datetime(record.get(field + "Normalized"))
            or observation_datetime(record.get(field))
            or observation_datetime(registry.get(field + "Normalized"))
            or observation_datetime(registry.get(field))
        )
        if timestamp:
            obj.add_attribute(relation, value=timestamp, to_ids=False)
    if not obj.attributes:
        return None
    obj.add_attribute("domain", value=name, to_ids=False)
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
                value="WhoisXML API returned no usable registration details.",
                to_ids=False,
                disable_correlation=True,
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "WhoisXML API Registration request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid WhoisXML API Registration request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
