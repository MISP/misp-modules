import json
import os
import re
from ipaddress import ip_address
from urllib.parse import urlsplit

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

REFERENCE = "https://developers.eclecticiq.com/reference/get_observables"
TYPES = {
    "domain": "domain",
    "hostname": "host",
    "url": "uri",
    "filename": "file",
    "email": "email",
    "email-src": "email",
    "email-dst": "email",
    "email-subject": "email-subject",
    "regkey": "winregistry",
    "md5": "hash-md5",
    "sha1": "hash-sha1",
    "sha256": "hash-sha256",
    "sha512": "hash-sha512",
    "user-agent": "user-agent",
}
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
IP_TYPES = ("ip-src", "ip-dst")
mispattributes = {
    "topics": ["Threat intelligence lookups"],
    "input": [*IP_TYPES, *TYPES],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = ["apikey", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "EclecticIQ Observable Lookup",
    "description": "Look up an observable and related entities in EclecticIQ Intelligence Center.",
    "module-type": ["expansion", "hover"],
    "requirements": ["requests", "pymisp", "EclecticIQ API token"],
    "features": (
        "Queries the administrator-configured Intelligence Center instance. Confirms the type and value of matching "
        "observables, then returns annotations about their parent entities."
    ),
    "references": [REFERENCE, "https://developers.eclecticiq.com/reference/get_entities"],
    "input": "A supported IP, DNS, URL, email, hash, filename or user-agent attribute.",
    "output": "Linked observable and entity annotations with source context.",
}


class EclecticIQError(ValueError):
    pass


def _normalize(kind, value):
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 4096
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise EclecticIQError("The observable must be a nonempty string without control characters.")
    if kind in IP_TYPES:
        address = ip_address(value)
        if getattr(address, "scope_id", None):
            raise EclecticIQError("Scoped IPv6 addresses are unsupported.")
        return f"ipv{address.version}", str(address)
    if kind in ("domain", "hostname"):
        value = value.removesuffix(".").encode("idna").decode("ascii").lower()
        if len(value) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in value.split(".")
        ):
            raise EclecticIQError("A valid DNS name is required.")
    if kind == "url":
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or any(c.isspace() for c in value)
        ):
            raise EclecticIQError("A valid HTTP or HTTPS URL is required.")
    if kind in HASH_LENGTHS:
        if not re.fullmatch(rf"[0-9a-fA-F]{{{HASH_LENGTHS[kind]}}}", value):
            raise EclecticIQError(f"Invalid {kind.upper()} hash.")
        value = value.lower()
    return TYPES[kind], value


def _connection(config):
    base = os.environ.get("MISP_ECLECTICIQ_URL", "").strip().rstrip("/")
    parsed = urlsplit(base)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or any(ord(char) <= 32 or ord(char) == 127 for char in base)
    ):
        raise EclecticIQError("Set MISP_ECLECTICIQ_URL to the HTTPS instance root on the module server.")
    token = config.get("apikey")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,2048}", token):
        raise EclecticIQError("An EclecticIQ API token is required.")
    return base, {"Accept": "application/json", "Authorization": f"Bearer {token}"}


def _get(base, headers, collection, params):
    response = requests.get(
        f"{base}/api/v2/{collection}", headers=headers, params=params, timeout=(5, 15), allow_redirects=False
    )
    if response.status_code != 200:
        raise EclecticIQError(f"EclecticIQ {collection} lookup returned HTTP {response.status_code}.")
    data = response.json()
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise EclecticIQError(f"EclecticIQ returned invalid {collection} data.")
    return rows, data.get("count")


def _add_annotation(event, target, label, details, first=None, last=None):
    report = MISPObject("annotation")
    report.comment = label
    report.add_attribute("ref", value=REFERENCE, to_ids=False)
    report.add_attribute("text", value=json.dumps(details, sort_keys=True), to_ids=False, disable_correlation=True)
    set_observation_window(report, first, last)
    report.add_reference(target, "describes")
    event.add_object(report)
    return report.uuid


def _meta(row):
    return row["meta"] if isinstance(row.get("meta"), dict) else {}


def _expand(event, attribute, base, headers, limit, kind, value):
    obs_type, target = _normalize(kind, value)
    rows, _ = _get(base, headers, "observables", {"filter[value]": target, "filter[type]": obs_type, "limit": limit})
    matches = {}
    for row in rows[:limit]:
        if row.get("type") == obs_type:
            try:
                match = _normalize(kind, row.get("value"))[1] == target
            except ValueError:
                continue
            if match and re.fullmatch(r"[0-9]{1,24}", str(row.get("id"))):
                matches[str(row["id"])] = row
    if not matches:
        _add_annotation(event, attribute["uuid"], "EclecticIQ observable lookup", {"matched": False})
        return
    used = set()
    for obs_id, row in matches.items():
        meta = _meta(row)
        related, count = _get(base, headers, "entities", {"filter[observables]": obs_id, "limit": limit})
        report = _add_annotation(
            event,
            attribute["uuid"],
            "EclecticIQ observable",
            {"id": obs_id, "type": obs_type, "maliciousness": meta.get("maliciousness"), "related_entity_count": count},
            meta.get("first_seen"),
            meta.get("last_seen"),
        )
        for entity in related[:limit]:
            entity_id = str(entity.get("id"))
            if entity_id in used or not re.fullmatch(
                r"(?:[0-9]{1,24}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})", entity_id
            ):
                continue
            data = entity["data"] if isinstance(entity.get("data"), dict) else {}
            meta = _meta(entity)
            context = {
                "id": entity_id,
                "title": data.get("title"),
                "type": data.get("type"),
                "confidence": data.get("confidence"),
                "sources": entity.get("sources"),
                "tags": meta.get("tags"),
                "estimated_threat_start_time": meta.get("estimated_threat_start_time"),
                "estimated_threat_end_time": meta.get("estimated_threat_end_time"),
                "estimated_observed_time": meta.get("estimated_observed_time"),
            }
            # STIX sighting bounds describe the parent sighting, not the queried observable.
            first, last = (
                (data.get("first_seen"), data.get("last_seen")) if data.get("type") == "sighting" else (None, None)
            )
            if data.get("type") == "eclecticiq-sighting":
                first = last = data.get("timestamp")
            _add_annotation(event, report, "EclecticIQ related entity", context, first, last)
            used.add(entity_id)
            if len(used) >= limit:
                return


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
        ):
            raise EclecticIQError("A supported attribute with a UUID is required.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise EclecticIQError("The config must be a JSON object.")
        limit = config.get("max_results")
        if limit in ("", None):
            limit = 10
        if not re.fullmatch(r"[0-9]{1,2}", str(limit)) or not 1 <= int(limit) <= 25:
            raise EclecticIQError("max_results must be an integer from 1 to 25.")
        base, headers = _connection(config)
        event = MISPEvent()
        event.add_attribute(**attribute)
        _expand(event, attribute, base, headers, int(limit), attribute["type"], attribute["value"])
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except EclecticIQError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "EclecticIQ request failed or returned invalid JSON."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid EclecticIQ lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
