import json
import re
from ipaddress import ip_address
from urllib.parse import urlsplit

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.sekoia.io/v2/inthreat"
REFERENCE = "https://docs.sekoia.com/cti/features/integrations/api/#looking-for-an-ioc"
IP_TYPES = ("ip-src", "ip-dst")
DNS_TYPES = ("domain", "hostname")
HASH_TYPES = {"md5": ("MD5", 32), "sha1": ("SHA-1", 40), "sha256": ("SHA-256", 64), "sha512": ("SHA-512", 128)}
mispattributes = {
    "topics": ["Threat intelligence lookups"],
    "input": [*IP_TYPES, *DNS_TYPES, "url", *HASH_TYPES],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = ["api_key", "mode", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sekoia Intelligence Center",
    "description": "Look up existing Sekoia threat intelligence for an observable.",
    "module-type": ["expansion", "hover"],
    "requirements": ["pymisp", "requests", "Sekoia Intelligence Center API key"],
    "features": (
        "Supports indicator, indicator context and observable search. Returns linked annotations and preserves "
        "observation dates reported by sighting and observed-data records."
    ),
    "references": [REFERENCE],
    "input": "A domain, hostname, IP address, URL or sample hash.",
    "output": "Linked Sekoia threat intelligence annotations.",
}


class SekoiaError(ValueError):
    pass


def _target(kind, value):
    if not isinstance(value, str) or not value or len(value) > 4096 or any(c.isspace() or ord(c) < 32 for c in value):
        raise SekoiaError("A valid observable is required.")
    if kind in IP_TYPES:
        address = ip_address(value)
        if getattr(address, "scope_id", None):
            raise SekoiaError("Scoped IPv6 addresses are unsupported.")
        return f"ipv{address.version}-addr", str(address)
    if kind in DNS_TYPES:
        name = value.removesuffix(".").encode("idna").decode("ascii").lower()
        if len(name) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")
        ):
            raise SekoiaError("A valid DNS name is required.")
        return "domain-name", name
    if kind == "url":
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
            raise SekoiaError("A valid HTTP or HTTPS URL is required.")
        return "url", value
    if not re.fullmatch(rf"[0-9a-fA-F]{{{HASH_TYPES[kind][1]}}}", value):
        raise SekoiaError(f"Invalid {kind.upper()} hash.")
    return "file", value.lower()


def _rows(data):
    if not isinstance(data, dict):
        raise SekoiaError("Sekoia returned an invalid response envelope.")
    rows = data.get("objects") if data.get("type") == "bundle" else data.get("items")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise SekoiaError("Sekoia returned invalid threat intelligence records.")
    for row in rows:
        if row.get("type") == "bundle":
            nested = row.get("objects")
            if not isinstance(nested, list) or not all(isinstance(item, dict) for item in nested):
                raise SekoiaError("Sekoia returned an invalid context bundle.")
            yield from nested
        else:
            yield row


def _lookup(mode, stix_type, value, key):
    headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
    if mode == "observables":
        response = requests.post(
            f"{API_URL}/observables/search",
            json={"term": value},
            params={"with_indicated_threats": "1"},
            headers=headers,
            timeout=(5, 15),
            allow_redirects=False,
        )
    else:
        endpoint = "indicators/context" if mode == "context" else "indicators"
        response = requests.get(
            f"{API_URL}/{endpoint}",
            params={"type": stix_type, "value": value},
            headers=headers,
            timeout=(5, 15),
            allow_redirects=False,
        )
    if response.status_code != 200:
        raise SekoiaError(f"Sekoia returned HTTP {response.status_code}. Check credentials and endpoint entitlement.")
    return _rows(response.json())


def _matches(kind, value, stix_type, row):
    if row.get("type") != stix_type:
        return False
    candidate = row.get("value")
    if kind in HASH_TYPES:
        hashes = row.get("hashes")
        candidate = hashes.get(HASH_TYPES[kind][0]) if isinstance(hashes, dict) else None
    try:
        return _target(kind, candidate)[1] == value
    except ValueError:
        return False


def _add(event, source, row, mode):
    obj = MISPObject("annotation")
    obj.comment = f"Sekoia Intelligence Center {mode}"
    obj.add_attribute("ref", value=REFERENCE, to_ids=False)
    obj.add_attribute("text", value=json.dumps(row, sort_keys=True), to_ids=False, disable_correlation=True)
    if row.get("type") == "observed-data":
        first, last = row.get("first_observed"), row.get("last_observed")
    else:
        first, last = row.get("first_seen"), row.get("last_seen")
    set_observation_window(obj, first, last)
    obj.add_reference(source["uuid"], "related-to")
    event.add_object(obj)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        source = request["attribute"]
        if (
            not isinstance(source, dict)
            or not check_input_attribute(source)
            or source["type"] not in mispattributes["input"]
        ):
            raise SekoiaError("A supported attribute with a UUID is required.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise SekoiaError("The config must be a JSON object.")
        key = config.get("api_key")
        if not isinstance(key, str) or not re.fullmatch(r"[!-~]{1,2048}", key):
            raise SekoiaError("A valid Sekoia api_key is required.")
        mode = config.get("mode") or "context"
        if mode not in ("indicators", "context", "observables"):
            raise SekoiaError("mode must be indicators, context or observables.")
        limit = config.get("max_results")
        if limit not in (None, "") and (not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100):
            raise SekoiaError("max_results must be an integer from 1 to 100.")
        limit = int(limit) if limit not in (None, "") else 25
        kind = source["type"]
        stix_type, value = _target(kind, source["value"])
        event = MISPEvent()
        event.add_attribute(**source)
        count = 0
        for row in _lookup(mode, stix_type, value, key):
            if mode == "observables" and not _matches(kind, value, stix_type, row):
                continue
            _add(event, source, row, mode)
            count += 1
            if count == limit:
                break
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except SekoiaError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Sekoia request failed or returned invalid JSON."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid Sekoia lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
