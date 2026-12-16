import json
import os
import re
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

REFERENCE = "https://developers.eclecticiq.com/reference/put_entities"
RESULT_KEY = "eclecticiq_indicator_publish"
IDS_TYPES = {
    "domain": "domain",
    "hostname": "host",
    "url": "uri",
    "md5": "hash-md5",
    "sha1": "hash-sha1",
    "sha256": "hash-sha256",
}
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
IP_TYPES = ("ip-src", "ip-dst")
TLP = {
    "clear": "CLEAR",
    "white": "WHITE",
    "green": "GREEN",
    "amber": "AMBER",
    "amber+strict": "AMBER_STRICT",
    "red": "RED",
}
TLP_ORDER = {v: idx for idx, v in enumerate(TLP.values())}
returns = "data"
moduleconfig = {
    "params": {
        "source_id": {"type": "string", "description": "EclecticIQ group source UUID"},
        "dry_run": {"type": "string", "description": "true previews; false publishes indicators", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "EclecticIQ Indicator Publish",
    "description": "Publish marked indicators from one MISP event to EclecticIQ Intelligence Center.",
    "module-type": ["action"],
    "requirements": ["pymisp", "requests", "EclecticIQ API token and group source UUID"],
    "features": (
        "Previews by default. Uses one EclecticIQ v2 entity upsert and stable external IDs for selected indicators. "
        "Carries forward source observation dates and TLP in the publication context."
    ),
    "references": [REFERENCE],
    "input": "A MISP event with eligible IDS-marked attributes and a target group source UUID.",
    "output": "A preview or confirmed entity IDs and linked annotations in workflow data.",
}


class PublishError(ValueError):
    pass


def _observable(kind, value):
    if not isinstance(value, str) or not value or len(value) > 4096 or any(c.isspace() or ord(c) < 32 for c in value):
        raise PublishError("The event contains an invalid IDS observable.")
    if kind in IP_TYPES:
        address = ip_address(value)
        if getattr(address, "scope_id", None):
            raise PublishError("Scoped IPv6 addresses are unsupported.")
        return f"ipv{address.version}", str(address)
    if kind in ("domain", "hostname"):
        value = value.removesuffix(".").encode("idna").decode("ascii").lower()
        if len(value) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in value.split(".")
        ):
            raise PublishError("The event contains an invalid IDS hostname or domain.")
    if kind == "url":
        url = urlsplit(value)
        if url.scheme not in ("http", "https") or not url.hostname or url.username is not None:
            raise PublishError("The event contains an invalid HTTP or HTTPS IDS URL.")
    if kind in HASH_LENGTHS:
        if not re.fullmatch(rf"[0-9a-fA-F]{{{HASH_LENGTHS[kind]}}}", value):
            raise PublishError("The event contains an invalid IDS file hash.")
        value = value.lower()
    return IDS_TYPES[kind], value


def _tag_colors(container, legacy_key):
    return [
        TLP[name[4:]]
        for key in ("Tag", legacy_key)
        for entry in container.get(key) or []
        if isinstance(entry, dict) and isinstance(tag := entry.get("Tag", entry), dict)
        if isinstance(label := tag.get("name"), str)
        if (name := label.casefold()).startswith("tlp:") and name[4:] in TLP
    ]


def _entity(event_uuid, event_colors, attribute, source_uuid):
    kind, value = _observable(attribute["type"], attribute["value"])
    attr_uuid = str(UUID(attribute["uuid"]))
    external_id = f"{{https://www.misp-project.org}}indicator-{attr_uuid}"
    first, last = (observation_datetime(attribute.get(bound)) for bound in ("first_seen", "last_seen"))
    if first and last and last < first:
        last = None
    description = [f"MISP event {event_uuid}", f"MISP attribute {attr_uuid}"]
    for field, stamp in (("first_seen", first), ("last_seen", last)):
        if stamp:
            description.append(f"{field} {stamp.isoformat()}")
    meta = {"tags": ["MISP"]}
    colors = event_colors + _tag_colors(attribute, "AttributeTag")
    if colors:
        meta["tlp_color"] = max(colors, key=TLP_ORDER.get)
    if latest := last or first:
        meta["estimated_observed_time"] = latest.isoformat()
    return (
        external_id,
        (attr_uuid, first, last),
        {
            "data": {
                "type": "indicator",
                "id": external_id,
                "title": value[:255],
                "description": "\n".join(description),
            },
            "meta": meta,
            "observables": [{"type": kind, "value": value}],
            "sources": [source_uuid],
        },
    )


def _rows(container, name):
    rows = container.get(name) or []
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise PublishError(f"{name} must be a list of MISP objects.")
    return rows


def _active(row):
    return row.get("deleted") not in (True, "1", "true")


def _plan(request):
    params = request.get("params", {})
    if not isinstance(params, dict):
        raise PublishError("The workflow params must be a JSON object.")
    source_uuid = str(UUID(params["source_id"]))
    mode = params.get("dry_run")
    mode = "true" if mode in (None, "") else str(mode).strip().lower()
    if mode not in ("true", "false"):
        raise PublishError("dry_run must be true or false.")
    data = request["data"]
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    event = data.get("Event", data) if isinstance(data, dict) else None
    if not isinstance(event, dict) or not _active(event):
        raise PublishError("Select exactly one active MISP event.")
    event_uuid = str(UUID(event["uuid"]))
    collections = dict(event, **data)
    rows = list(_rows(collections, "Attribute"))
    for obj in _rows(collections, "Object"):
        if _active(obj):
            rows.extend(_rows(obj, "Attribute"))
    colors = _tag_colors(event, "EventTag")
    if data is not event:
        colors.extend(_tag_colors(data, "EventTag"))
    entries, references = {}, {}
    for attr in rows:
        kind = attr.get("type")
        if _active(attr) and attr.get("to_ids") in (True, "1", "true") and kind in (*IDS_TYPES, *IP_TYPES):
            external_id, ref, entry = _entity(event_uuid, colors, attr, source_uuid)
            if external_id in entries and entries[external_id] != entry:
                raise PublishError("The event contains conflicting attributes with the same UUID.")
            references[external_id], entries[external_id] = ref, entry
            if len(entries) > 100:
                raise PublishError("The event contains more than 100 eligible indicators.")
    return event_uuid, mode == "true", {"data": list(entries.values())}, references


def _publish(payload):
    base = os.environ.get("MISP_ECLECTICIQ_URL", "").strip().rstrip("/")
    url = urlsplit(base)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.query
        or url.fragment
        or any(ord(char) <= 32 or ord(char) == 127 for char in base)
    ):
        raise PublishError("Set MISP_ECLECTICIQ_URL to the HTTPS instance root on the module server.")
    token = os.environ.get("MISP_ECLECTICIQ_TOKEN", "")
    if not re.fullmatch(r"[!-~]{1,2048}", token):
        raise PublishError("Set MISP_ECLECTICIQ_TOKEN on the module server.")
    response = requests.put(
        f"{base}/api/v2/entities",
        json=payload,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    if response.status_code not in (200, 201):
        raise PublishError(f"EclecticIQ entity upsert returned HTTP {response.status_code}.")
    data = response.json()
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("data"), dict) for row in rows
    ):
        raise PublishError("EclecticIQ did not confirm the requested entities.")
    return base, {row["data"].get("id"): str(UUID(row["id"])) for row in rows}


def _confirmed(base, ids, references):
    if ids.keys() != references.keys():
        raise PublishError("EclecticIQ confirmed a different set of entities. Check the target group before retrying.")
    objects = []
    for external_id, entity_id in ids.items():
        attr_uuid, first, last = references[external_id]
        obj = MISPObject("annotation", standalone=False)
        obj.comment = "EclecticIQ indicator publication"
        obj.add_attribute("ref", value=f"{base}/entity/{entity_id}", to_ids=False)
        obj.add_attribute("text", value=f"EclecticIQ entity {entity_id}", to_ids=False)
        set_observation_window(obj, first, last)
        obj.add_reference(attr_uuid, "describes")
        objects.append(json.loads(obj.to_json()))
    return objects


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        if not isinstance(request, dict):
            raise PublishError("The workflow request must be a JSON object.")
        event_uuid, dry_run, payload, references = _plan(request)
        result = {"event_uuid": event_uuid, "dry_run": dry_run, "indicator_count": len(references)}
        if dry_run:
            result["payload"] = payload
        elif references:
            base, ids = _publish(payload)
            result["Object"] = _confirmed(base, ids, references)
            result["entity_ids"] = list(ids.values())
        return {"result_key": RESULT_KEY, "data": result}
    except PublishError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "EclecticIQ request failed or returned invalid JSON. Check the target group before retrying."}
    except (KeyError, TypeError, ValueError, AttributeError):
        return {"error": "Invalid EclecticIQ workflow request, source UUID or response."}


def introspection():
    return {"topics": ["Indicator sharing"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
