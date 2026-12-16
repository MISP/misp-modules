import json
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import requests
from pymisp import MISPAttribute, MISPEvent, MISPObject

from . import check_input_attribute, standard_error_message

API_URL = "https://www.circl.lu/pdns/query"
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
TIMESTAMP_FIELDS = ("time_first", "time_last", "time_first_ms", "time_last_ms", "zone_time_first", "zone_time_last")

mispattributes = {
    "topics": ["DNS and passive DNS"],
    "input": ["hostname", "domain", "ip-src", "ip-dst", "ip-src|port", "ip-dst|port"],
    "format": "misp_standard",
    "output": [],
    "objects": ["passive-dns"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "0.3",
    "author": "Alexandre Dulaunoy",
    "description": "Module to access CIRCL Passive DNS.",
    "module-type": ["expansion", "hover"],
    "name": "CIRCL Passive DNS",
    "logo": "passivedns.png",
    "requirements": [
        "requests",
        "A CIRCL passive DNS account with username & password",
    ],
    "features": (
        "This module takes a hostname, domain or ip-address (ip-src or ip-dst) attribute as input, and queries the"
        " CIRCL Passive DNS REST API and returns the associated passive DNS entries as MISP objects."
        " The object first_seen and last_seen fields contain the record's UTC observation dates when available."
        " A username and password are required."
    ),
    "references": [
        "https://www.circl.lu/services/passive-dns/",
        "https://datatracker.ietf.org/doc/draft-dulaunoy-dnsop-passive-dns-cof/",
    ],
    "input": "Hostname, domain, or ip-address attribute.",
    "output": "Passive DNS objects related to the input attribute.",
}
moduleconfig = ["username", "password"]


def _observation_time(value, milliseconds=False):
    if type(value) not in (int, float, str):
        return None
    try:
        if isinstance(value, str):
            value = float(value)
        if milliseconds:
            return EPOCH + timedelta(milliseconds=value)
        return EPOCH + timedelta(seconds=value)
    except (ValueError, OverflowError):
        return None


def _observation_window(timestamps):
    first = timestamps.get("time_first_ms") or timestamps.get("time_first")
    last = timestamps.get("time_last_ms") or timestamps.get("time_last")
    if first is None and last is None:
        first, last = timestamps.get("zone_time_first"), timestamps.get("zone_time_last")
    if first is not None and last is not None and last < first:
        last = None
    return first, last


class PassiveDNSParser:
    def __init__(self, attribute, authentication):
        self.misp_event = MISPEvent()
        self.attribute = MISPAttribute()
        self.attribute.from_dict(**attribute)
        self.misp_event.add_attribute(**self.attribute)
        self.authentication = authentication

    def get_results(self):
        if hasattr(self, "result"):
            return self.result
        event = self.misp_event.to_dict()
        results = {key: event[key] for key in ("Attribute", "Object")}
        return {"results": results}

    def parse(self):
        value = self.attribute.value.split("|")[0] if "|" in self.attribute.type else self.attribute.value

        try:
            response = requests.get(f"{API_URL}/{quote(value, safe=':')}", auth=self.authentication, timeout=15)
            response.raise_for_status()
            results = [json.loads(line) for line in response.text.splitlines() if line.strip()]
        except requests.RequestException:
            self.result = {
                "error": "There is an authentication error, please make sure you supply correct credentials."
            }
            return
        except ValueError:
            self.result = {"error": "CIRCL Passive DNS returned an invalid response."}
            return

        if not results:
            self.result = {"error": "Not found"}
            return
        if any(not isinstance(record, dict) for record in results):
            self.result = {"error": "CIRCL Passive DNS returned an invalid response."}
            return

        observations = []
        for result in results:
            timestamps = {
                field: timestamp
                for field in TIMESTAMP_FIELDS
                if (timestamp := _observation_time(result.get(field), milliseconds=field.endswith("_ms"))) is not None
            }
            first_seen, last_seen = _observation_window(timestamps)
            observations.append((last_seen, first_seen, timestamps, result))

        observations.sort(key=lambda observation: (observation[0] is None, observation[0]))
        for last_seen, first_seen, timestamps, result in observations:
            pdns_object = MISPObject("passive-dns")
            for relation in ("count", "origin", "rrtype", "rrname", "rdata"):
                if result.get(relation) is not None:
                    pdns_object.add_attribute(relation, result[relation])
            for relation, timestamp in timestamps.items():
                pdns_object.add_attribute(relation, timestamp)
            if first_seen is not None:
                pdns_object.first_seen = first_seen
            if last_seen is not None:
                pdns_object.last_seen = last_seen
            pdns_object.add_reference(self.attribute.uuid, "associated-to")
            self.misp_event.add_object(pdns_object)


def dict_handler(request: dict):
    if not request.get("config"):
        return {"error": "CIRCL Passive DNS authentication is missing."}
    if not request["config"].get("username") or not request["config"].get("password"):
        return {"error": "CIRCL Passive DNS authentication is incomplete, please provide your username and password."}
    authentication = (request["config"]["username"], request["config"]["password"])
    if not request.get("attribute") or not check_input_attribute(request["attribute"]):
        return {"error": f"{standard_error_message}, which should contain at least a type, a value and an uuid."}
    attribute = request["attribute"]
    if not any(input_type == attribute["type"] for input_type in mispattributes["input"]):
        return {"error": "Unsupported attribute type."}
    pdns_parser = PassiveDNSParser(attribute, authentication)
    pdns_parser.parse()
    return pdns_parser.get_results()


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
