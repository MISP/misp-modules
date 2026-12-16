import json
import re
from ipaddress import ip_address

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

FEED_URL = "https://check.torproject.org/exit-addresses"
MAX_BYTES = 2 * 1024 * 1024
mispattributes = {
    "topics": ["Network infrastructure"],
    "input": ["ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["tor-node"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Tor Project Exit Observations",
    "description": "Look up an IP address in the Tor Project's exit-address feed.",
    "module-type": ["expansion", "hover"],
    "logo": "",
    "requirements": ["requests", "pymisp"],
    "features": (
        "Returns a tor-node object per matching relay fingerprint. Observation dates come from ExitAddress rows in the"
        " current feed. Relay descriptor publication is stored separately. An absent address produces no enrichment."
    ),
    "references": [FEED_URL, "https://metrics.torproject.org/collector.html#tor-exit-lists"],
    "input": "An ip-src or ip-dst attribute.",
    "output": "Linked tor-node objects with exit address, relay fingerprint and observation window.",
}


def _feed():
    with requests.get(FEED_URL, timeout=(5, 15), allow_redirects=False, stream=True) as response:
        if response.status_code != 200:
            raise ValueError(f"Tor Project feed returned HTTP {response.status_code}.")
        content = bytearray()
        for chunk in response.iter_content(chunk_size=32768):
            if len(content) + len(chunk) > MAX_BYTES:
                raise ValueError("Tor Project feed exceeded the response size limit.")
            content.extend(chunk)
    return content.decode("ascii")


def _match(feed, address):
    fingerprint, published = None, None
    rows = {}
    found_node = False
    for line in feed.splitlines():
        field, _, value = line.partition(" ")
        if field == "ExitNode":
            fingerprint = value.upper() if re.fullmatch(r"[0-9a-fA-F]{40}", value) else None
            published = None
            found_node |= fingerprint is not None
        elif field == "Published":
            published = observation_datetime(value)
        elif field == "ExitAddress" and fingerprint:
            exit_address, _, observed = value.partition(" ")
            try:
                if ip_address(exit_address) != address:
                    continue
            except ValueError:
                continue
            timestamp = observation_datetime(observed)
            if timestamp is None:
                continue
            first, last, publication = rows.get(fingerprint, (timestamp, timestamp, published))
            if timestamp >= last and published is not None:
                publication = published
            rows[fingerprint] = (min(first, timestamp), max(last, timestamp), publication)
    if not found_node:
        raise ValueError("Tor Project returned an invalid exit-address feed.")
    return rows


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute):
            raise ValueError("An IP attribute with type, value and uuid is required.")
        if attribute["type"] not in mispattributes["input"] or not isinstance(attribute["value"], str):
            raise ValueError("An ip-src or ip-dst attribute is required.")
        address = ip_address(attribute["value"].strip())
        if getattr(address, "scope_id", None):
            raise ValueError("A scoped IPv6 address cannot be looked up in the exit-address feed.")
        event = MISPEvent()
        event.add_attribute(**attribute)
        for fingerprint, (first, last, published) in _match(_feed(), address).items():
            node = MISPObject("tor-node")
            node.comment = "Tor Project exit-address observation"
            node.add_attribute("address", value=str(address), to_ids=False)
            node.add_attribute("fingerprint", value=fingerprint, to_ids=False, disable_correlation=True)
            if published is not None:
                node.add_attribute("published", value=published, to_ids=False)
            set_observation_window(node, first, last)
            node.add_reference(attribute["uuid"], "related-to")
            event.add_object(node)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Tor Project exit-address feed request failed."}
    except UnicodeError:
        return {"error": "Tor Project returned an invalid exit-address feed encoding."}
    except ValueError as exc:
        return {"error": str(exc)}
    except (TypeError, KeyError):
        return {"error": "Invalid Tor Project lookup request."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=[])
