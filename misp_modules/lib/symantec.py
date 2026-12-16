"""Read-only Symantec Threat Intel lookups for Endpoint Security and CBX."""

import json
import re
from ipaddress import ip_address
from urllib.parse import quote, urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

CONFIG = ["region", "oauth_credentials", "token"]
GATEWAYS = {
    "us": "https://api.sep.securitycloud.symantec.com",
    "eu": "https://api.sep.eu.securitycloud.symantec.com",
    "in": "https://api.sep.in.securitycloud.symantec.com",
    "cbx-us": "https://api.us.security.com",
    "cbx-eu": "https://api.eu.security.com",
}


class SymantecError(Exception):
    """Only raise with a safe message suitable for MISP."""


def normalize(kind, value):
    if not isinstance(value, str) or not value or len(value) > 8192 or re.search(r"[\s\x00-\x1f\x7f]", value):
        raise ValueError
    if kind == "sha256" and re.fullmatch("[a-fA-F0-9]{64}", value):
        return value.lower()
    if kind == "vulnerability" and re.fullmatch("CVE-[0-9]{4}-[0-9]{4,}", value, re.I):
        return value.upper()
    if kind in ("ip-src", "ip-dst") and "%" not in value:
        return str(ip_address(value))
    if kind in ("domain", "hostname"):
        domain = value.removesuffix(".").encode("idna").decode().lower()
        labels = domain.split(".")
        if (
            len(labels) >= 2
            and len(domain) <= 253
            and not labels[-1].isdigit()
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
        ):
            return domain
    if kind == "url":
        parts = urlsplit(value)
        if parts.scheme in ("http", "https") and parts.hostname and parts.username is None and parts.port != 0:
            return value
    raise ValueError


def _snake_case(record):
    # SES uses camelCase and CBX uses snake_case for the same fields.
    return {re.sub(r"(?<!^)(?=[A-Z])", "_", key).lower(): value for key, value in record.items()}


def _request(method, url, authorization, **kwargs):
    headers = {"Authorization": authorization, "Accept": "application/json"}
    response = requests.request(method, url, headers=headers, timeout=(5, 20), allow_redirects=False, **kwargs)
    if response.status_code != 200:
        raise SymantecError(f"Symantec returned HTTP {response.status_code}.")
    data = response.json(object_hook=_snake_case)
    if not isinstance(data, dict) or not data or any(k in data for k in ("error", "error_code", "error_message")):
        raise SymantecError("Unexpected Symantec response.")
    return data


def _lookup(config, operation, kind, value):
    # Related matches the host only. Avoid transmitting a URL's path and query.
    if kind == "url" and operation == "related":
        host = urlsplit(value).hostname
        try:
            value = normalize("ip-dst", host)
            kind = "ip-dst"
        except ValueError:
            value = normalize("domain", host)
            kind = "domain"
    region = (config.get("region") or "").lower()
    if region not in GATEWAYS:
        raise SymantecError("Set the Symantec region to us, eu, in, cbx-us or cbx-eu.")
    base = GATEWAYS[region]
    cbx = region.startswith("cbx-")
    token = config.get("token")
    if not token:
        credentials = config.get("oauth_credentials")
        if not credentials or not re.fullmatch(r"(?:Basic )?[A-Za-z0-9+/]+=*", credentials):
            raise SymantecError("Configure Symantec OAuth credentials or a bearer token.")
        auth_path = "/common/v1/oauth2/tokens" if cbx else "/v1/oauth2/tokens"
        auth = "Basic " + credentials.removeprefix("Basic ")
        token = _request("POST", base + auth_path, auth, data={"grant_type": "client_credentials"}).get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
        raise SymantecError("Missing or invalid Symantec bearer token.")

    resource = {"sha256": "file", "vulnerability": "cve"}.get(kind, "network")
    prefix = "/common/threat-intel/v1" if cbx else "/v1/threat-intel"
    if operation == "history":
        path = "insight/network/history"
    elif operation == "processchain" and cbx:
        path = "process-chain/file"
    else:
        path = f"{operation}/{resource}"
    parameter = f"[{value}]" if kind in ("ip-src", "ip-dst") and ":" in value else value
    url = f"{base}{prefix}/{path}/{quote(parameter, safe='')}"
    data = _request("GET", url, "Bearer " + token)
    if resource not in data:
        raise SymantecError("Missing indicator in Symantec response.")
    if kind == "url":
        if data[resource].lower() != value.lower():
            raise SymantecError("Symantec returned a different URL.")
    else:
        echo = data[resource]
        if kind in ("ip-src", "ip-dst"):
            echo = echo.removeprefix("[").removesuffix("]")
        if normalize(kind, echo) != value:
            raise SymantecError("Symantec returned a different indicator.")
    return data


def rows(record, key):
    values = record.get(key, [])
    if not isinstance(values, list) or not all(isinstance(item, dict) for item in values):
        raise ValueError
    return values


def observe(obj, row):
    """Apply only the bounds reported for this record."""
    for item in (obj, *obj.attributes):
        set_observation_window(item, row.get("first_seen"), row.get("last_seen"))
    return obj


def expand(q, kinds, operation, parse):
    if q is False:
        return False
    try:
        request = json.loads(q)
        source = request["attribute"]
        kind = source["type"]
        if kind not in kinds or not isinstance(source["uuid"], str):
            raise ValueError
        UUID(source["uuid"])
        value = normalize(kind, source["value"])
        event = MISPEvent()
        original = event.add_attribute(**source)
        data = _lookup(request.get("config") or {}, operation, kind, value)
        for obj in parse(data, original.uuid):
            event.add_object(obj)
        if not event.objects:
            note = MISPObject("annotation", strict=True)
            note.add_attribute("text", value=f"No Symantec {operation} records returned.", to_ids=False)
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        result = json.loads(event.to_json())
        return {"results": {key: result[key] for key in ("Attribute", "Object")}}
    except SymantecError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Symantec request failed or returned invalid JSON."}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError, OverflowError, RecursionError):
        return {"error": "Invalid Symantec lookup or response."}
