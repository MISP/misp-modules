import json
import os
import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import quote

from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

MAX_FILE_BYTES = 32 * 1024 * 1024
CATALOG = "https://iplists.firehol.org/"
mispattributes = {
    "topics": ["Blocklists and reputation"],
    "input": ["ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = ["max_age_days"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "FireHOL Blocklist Check",
    "description": "Check an IP address for exact membership in local FireHOL blocklist snapshots.",
    "module-type": ["expansion", "hover"],
    "logo": "",
    "requirements": ["A directory containing FireHOL .ipset or .netset snapshots"],
    "features": (
        "Set MISP_FIREHOL_LISTS on the module server. Each matching snapshot becomes an annotation "
        "with the matched network and available source dates. max_age_days defaults to 365; 0 includes dated "
        "snapshots of any age. Observation bounds describe membership in the dated snapshot."
    ),
    "references": [CATALOG, "https://github.com/firehol/blocklist-ipsets"],
    "input": "One ip-src or ip-dst attribute.",
    "output": "Linked annotations for matching FireHOL snapshots.",
}


class FireHOLError(ValueError):
    pass


def _snapshot_date(value):
    if not value:
        return None
    try:
        return datetime.strptime(value, "%a %b %d %H:%M:%S %Z %Y").replace(tzinfo=timezone.utc)
    except ValueError:
        return observation_datetime(value)


def _sets():
    location = os.environ.get("MISP_FIREHOL_LISTS", "")
    directory = Path(location)
    if not directory.is_absolute() or not directory.is_dir():
        raise FireHOLError("Set MISP_FIREHOL_LISTS to an absolute directory of FireHOL snapshots on the module server.")
    files = sorted(path for path in directory.iterdir() if path.suffix in (".ipset", ".netset") and path.is_file())
    if not files:
        raise FireHOLError("No .ipset or .netset snapshots are available in MISP_FIREHOL_LISTS.")
    return files


def _match(path, address, cutoff):
    metadata = {}
    matched = None
    with path.open("rb") as snapshot:
        size = 0
        for raw in snapshot:
            size += len(raw)
            if size > MAX_FILE_BYTES:
                raise FireHOLError("A FireHOL snapshot exceeded the 32 MiB size limit.")
            text = raw.decode("utf-8", errors="replace").strip()
            if text.startswith("#"):
                field, _, value = text[1:].partition(":")
                if field.strip() in ("Source File Date", "This File Date", "Category", "Version"):
                    metadata[field.strip()] = value.strip()
                continue
            entry = text.partition("#")[0].strip()
            if not entry:
                continue
            try:
                network = ip_network(entry)
            except ValueError:
                raise FireHOLError("A FireHOL snapshot contains an invalid address or network.") from None
            if address in network and (matched is None or network.prefixlen > matched.prefixlen):
                matched = network
    source_date = _snapshot_date(metadata.get("Source File Date"))
    snapshot_date = _snapshot_date(metadata.get("This File Date")) or source_date
    age_date = source_date or snapshot_date
    if matched is None or (cutoff is not None and age_date is not None and age_date < cutoff):
        return None
    return str(matched), metadata, snapshot_date


def _expand(event, attribute, address, config):
    days = config.get("max_age_days")
    if days is None or days == "":
        days = 365
    if not re.fullmatch(r"[0-9]{1,4}", str(days)) or int(days) > 3650:
        raise FireHOLError("max_age_days must be an integer from 0 to 3650.")
    cutoff = datetime.now(timezone.utc) - timedelta(days=int(days)) if int(days) else None
    for path in _sets():
        result = _match(path, address, cutoff)
        if result is None:
            continue
        network, metadata, observed = result
        annotation = MISPObject("annotation")
        annotation.comment = "FireHOL IP blocklist snapshot membership"
        details = {"list": path.stem, "matched_network": network, **metadata}
        annotation.add_attribute(
            "text", value=json.dumps(details, sort_keys=True), to_ids=False, disable_correlation=True
        )
        annotation.add_attribute("ref", value=f"{CATALOG}?ipset={quote(path.stem, safe='')}", to_ids=False)
        set_observation_window(annotation, observed, observed)
        annotation.add_reference(attribute["uuid"], "describes")
        event.add_object(annotation)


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
            or not isinstance(attribute["value"], str)
        ):
            raise FireHOLError("One IP address attribute with a UUID is required.")
        address = ip_address(attribute["value"].strip())
        if getattr(address, "scope_id", None):
            raise FireHOLError("Scoped IPv6 addresses cannot be matched against FireHOL snapshots.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise FireHOLError("The config must be a JSON object.")
        event = MISPEvent()
        event.add_attribute(**attribute)
        _expand(event, attribute, address, config)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except FireHOLError as exc:
        return {"error": str(exc)}
    except OSError:
        return {"error": "A local FireHOL snapshot could not be read."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid FireHOL lookup request or IP address."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
