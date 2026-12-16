import hashlib
import json
import re
from ipaddress import ip_address
from urllib.parse import quote, urlsplit

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://api.maltiverse.com"
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
IP_TYPES = ("ip-src", "ip-dst")
DNS_TYPES = ("domain", "hostname")
mispattributes = {
    "topics": ["Blocklists and reputation", "Threat intelligence lookups"],
    "input": [*IP_TYPES, *DNS_TYPES, "url", *HASH_LENGTHS],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "domain-ip", "file"],
    "analyst_data": False,
}
moduleconfig = ["apikey", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Maltiverse Lookup",
    "description": "Look up existing Maltiverse threat intelligence by IP address, hostname, URL or sample hash.",
    "module-type": ["expansion", "hover"],
    "logo": "",
    "requirements": ["requests", "pymisp"],
    "features": (
        "Returns provider classification and separate source observations. DNS history yields domain-IP objects. "
        "URLs are queried by their SHA-256 checksum. apikey is an optional bearer token. max_results defaults to 25 "
        "source or resolution records per collection (1–100). Dates come from source sightings and DNS observations."
    ),
    "references": ["https://github.com/maltiverse/python-maltiverse"],
    "input": "An IP, domain, hostname, URL or MD5, SHA-1, SHA-256 or SHA-512 hash.",
    "output": "Linked Maltiverse annotations, domain-IP objects and file objects when available.",
}


class MaltiverseError(ValueError):
    pass


def _hostname(value):
    name = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in name.split(".")):
        raise MaltiverseError("A valid DNS name is required.")
    return name


def _target(attribute):
    kind, raw = attribute["type"], attribute["value"]
    if not isinstance(raw, str) or not raw.strip():
        raise MaltiverseError("The Maltiverse query must be a nonempty string.")
    value = raw.strip()
    if kind in IP_TYPES:
        address = ip_address(value)
        if getattr(address, "scope_id", None):
            raise MaltiverseError("Scoped IPv6 addresses cannot be looked up in Maltiverse.")
        return f"ip/{quote(str(address), safe='')}", "ip_addr", str(address)
    if kind in DNS_TYPES:
        name = _hostname(value)
        return f"hostname/{name}", "hostname", name
    if kind == "url":
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or any(c.isspace() or ord(c) < 32 for c in value)
        ):
            raise MaltiverseError("An HTTP(S) URL without user information or whitespace is required.")
        checksum = hashlib.sha256(value.encode("utf-8")).hexdigest()
        return f"url/{checksum}", "urlchecksum", checksum
    if not re.fullmatch(rf"[0-9a-fA-F]{{{HASH_LENGTHS[kind]}}}", value):
        raise MaltiverseError(f"Invalid {kind.upper()} sample hash.")
    value = value.lower()
    return (f"sample/{value}" if kind == "sha256" else f"sample/{kind}/{value}"), kind, value


def _get(endpoint, expected_field, expected_value, config):
    headers = {"Accept": "application/json"}
    token = config.get("apikey")
    if token is not None:
        if not isinstance(token, str) or (token.strip() and not re.fullmatch(r"[!-~]+", token.strip())):
            raise MaltiverseError("The Maltiverse token must be a string without embedded whitespace.")
        if token.strip():
            headers["Authorization"] = f"Bearer {token.strip()}"
    response = requests.get(f"{API_URL}/{endpoint}", headers=headers, timeout=(5, 25), allow_redirects=False)
    if response.status_code == 404:
        return None
    if response.status_code != 200:
        raise MaltiverseError(f"Maltiverse returned HTTP {response.status_code}.")
    data = response.json()
    if not isinstance(data, dict):
        raise MaltiverseError("Maltiverse returned an unexpected response.")
    value = data.get(expected_field)
    if expected_field == "ip_addr" and isinstance(value, str):
        value = str(ip_address(value))
    if not isinstance(value, str) or value.casefold() != expected_value.casefold():
        raise MaltiverseError("Maltiverse returned a different observable than requested.")
    return data


def _add_annotation(event, attribute, context, endpoint, label, first=None, last=None):
    obj = MISPObject("annotation")
    obj.comment = label
    obj.add_attribute("text", value=json.dumps(context, sort_keys=True), to_ids=False, disable_correlation=True)
    obj.add_attribute("ref", value=f"{API_URL}/{endpoint}", to_ids=False)
    set_observation_window(obj, first, last)
    obj.add_reference(attribute["uuid"], "describes")
    event.add_object(obj)


def _add_resolutions(event, attribute, rows, limit):
    name = _hostname(attribute["value"])
    dates = {}
    for row in rows[:limit]:
        if not isinstance(row, dict) or not isinstance(row.get("ip_addr"), str):
            raise MaltiverseError("Maltiverse returned an invalid DNS resolution.")
        address = str(ip_address(row["ip_addr"]))
        observations = dates.setdefault(address, [])
        if (seen := observation_datetime(row.get("timestamp"))) is not None:
            observations.append(seen)
    for address, observations in dates.items():
        obj = MISPObject("domain-ip")
        obj.add_attribute("hostname", value=name, to_ids=False)
        obj.add_attribute("ip", value=address, to_ids=False)
        set_observation_window(obj, min(observations, default=None), max(observations, default=None))
        obj.add_reference(attribute["uuid"], "related-to")
        event.add_object(obj)


def _expand(event, attribute, data, endpoint, limit):
    context = {
        key: data[key]
        for key in (
            "classification",
            "tag",
            "creation_time",
            "modification_time",
            "last_online_time",
            "url",
            "domain",
            "as_number",
            "as_name",
            "country_code",
        )
        if key in data
    }
    if isinstance(listings := data.get("blacklist"), list):
        for listing in listings[:limit]:
            if not isinstance(listing, dict):
                raise MaltiverseError("Maltiverse returned an invalid source observation.")
            _add_annotation(
                event,
                attribute,
                listing,
                endpoint,
                "Maltiverse source observation",
                listing.get("first_seen"),
                listing.get("last_seen"),
            )
        if len(listings) > limit:
            context["source_observations_available"] = len(listings)
    if attribute["type"] in DNS_TYPES and isinstance(resolutions := data.get("resolved_ip"), list):
        _add_resolutions(event, attribute, resolutions, limit)
        if len(resolutions) > limit:
            context["dns_observations_available"] = len(resolutions)
    if attribute["type"] in HASH_LENGTHS:
        obj = MISPObject("file")
        for kind, length in HASH_LENGTHS.items():
            if isinstance(value := data.get(kind), str) and re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", value):
                obj.add_attribute(kind, value=value.lower(), to_ids=False)
        obj.add_reference(attribute["uuid"], "related-to")
        event.add_object(obj)
    if context:
        _add_annotation(event, attribute, context, endpoint, "Maltiverse catalog context")


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if (
            not isinstance(attribute, dict)
            or not check_input_attribute(attribute)
            or attribute["type"] not in mispattributes["input"]
        ):
            raise MaltiverseError("A supported attribute with a UUID is required.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise MaltiverseError("The config must be a JSON object.")
        limit = config.get("max_results")
        if limit is None or limit == "":
            limit = 25
        if not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100:
            raise MaltiverseError("max_results must be an integer from 1 to 100.")
        endpoint, field, value = _target(attribute)
        event = MISPEvent()
        event.add_attribute(**attribute)
        if (data := _get(endpoint, field, value, config)) is not None:
            _expand(event, attribute, data, endpoint, int(limit))
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except MaltiverseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Maltiverse request failed or returned invalid JSON."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid Maltiverse lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
