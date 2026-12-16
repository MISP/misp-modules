import json
import os
import re
from ipaddress import ip_address
from urllib.parse import urlsplit

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

DEFAULT_URL = "https://nerd.cesnet.cz/nerd"
REFERENCE = "https://github.com/CESNET/NERD"
mispattributes = {
    "topics": ["Blocklists and reputation"],
    "input": ["ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "domain-ip"],
    "analyst_data": False,
}
moduleconfig = ["apikey", "mode"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "NERD IP Reputation",
    "description": "Look up IPv4 reputation in the Network Entity Reputation Database.",
    "module-type": ["expansion", "hover"],
    "requirements": ["requests", "pymisp", "NERD API key"],
    "features": (
        "Returns reputation, network, blacklist and tag context. Full mode also includes the provider's "
        "latest recorded activity when available."
    ),
    "references": [REFERENCE],
    "input": "An IPv4 address.",
    "output": "A linked reputation annotation and a domain-ip object for a returned hostname.",
}


class NerdError(ValueError):
    pass


def _lookup(address, config):
    base = os.environ.get("MISP_NERD_URL", DEFAULT_URL).strip().rstrip("/")
    parsed = urlsplit(base)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or any(ord(char) <= 32 or ord(char) == 127 for char in base)
    ):
        raise NerdError("MISP_NERD_URL must be an HTTPS instance URL.")
    key = config.get("apikey")
    if not isinstance(key, str) or not re.fullmatch(r"[!-~]{1,2048}", key):
        raise NerdError("A valid NERD API key is required.")
    mode = config.get("mode") or "basic"
    if mode not in ("basic", "full"):
        raise NerdError("mode must be basic or full.")
    path = f"{base}/api/v1/ip/{address}"
    response = requests.get(
        f"{path}/full" if mode == "full" else path,
        headers={"Authorization": key, "Accept": "application/json"},
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code == 404:
        data = response.json()
        # NERD's API documentation and server code use different no-match messages.
        if (
            isinstance(data, dict)
            and data.get("ip") == address
            and data.get("error") in ("Not found", "IP address not found")
        ):
            return None, base
    if response.status_code != 200:
        raise NerdError(f"NERD returned HTTP {response.status_code}.")
    data = response.json()
    if not isinstance(data, dict) or data.get("ip") != address:
        raise NerdError("NERD did not identify the queried IP address.")
    return data, base


def _expand(event, attribute, address, data, base):
    report = MISPObject("annotation")
    report.comment = "NERD IP reputation"
    report.add_attribute("ref", value=f"{base}/ip/{address}", to_ids=False)
    info = {"listed": data is not None}
    if data:
        info.update(
            {
                key: data[key]
                for key in ("rep", "asn", "bgppref", "geo", "bl", "tags", "threat_category", "events_meta")
                if key in data
            }
        )
        set_observation_window(
            report, first=data.get("first_seen"), last=data.get("last_activity") or data.get("last_seen")
        )
        hostname = data.get("hostname")
        if isinstance(hostname, str) and 1 <= len(hostname) <= 253 and re.fullmatch(r"[\w.-]+", hostname, re.ASCII):
            obj = MISPObject("domain-ip")
            obj.add_attribute("hostname", value=hostname.rstrip("."), to_ids=False)
            obj.add_attribute("ip", value=address, to_ids=False)
            obj.add_reference(attribute["uuid"], "related-to")
            report.add_reference(obj.uuid, "describes")
            event.add_object(obj)
    report.add_attribute("text", value=json.dumps(info, sort_keys=True), to_ids=False, disable_correlation=True)
    report.add_reference(attribute["uuid"], "describes")
    event.add_object(report)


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
            raise NerdError("An IP attribute with a UUID is required.")
        if not isinstance(attribute["value"], str) or (address := ip_address(attribute["value"])).version != 4:
            raise NerdError("NERD IP lookup requires an IPv4 address.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise NerdError("The config must be a JSON object.")
        event = MISPEvent()
        event.add_attribute(**attribute)
        data, base = _lookup(str(address), config)
        _expand(event, attribute, str(address), data, base)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except NerdError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "NERD request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError):
        return {"error": "Invalid NERD reputation lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
