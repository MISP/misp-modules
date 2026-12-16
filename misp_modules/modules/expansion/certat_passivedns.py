import json
import re
import socket
import time
from ipaddress import ip_address

from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

HOST = "pdns.cert.at"
PORT = 43
MAX_RESPONSE = 1024 * 1024
TIMEOUT = 15
REFERENCE = "https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/analyzers/CERTatPassiveDNS"
FORMAT_REFERENCE = "https://2014.peeringdays.eu/media/document/passive_dns_otmar_lendl.pdf#page=6"
IP_TYPES = ("ip-src", "ip-dst")
mispattributes = {
    "topics": ["DNS and passive DNS"],
    "input": [*IP_TYPES, "domain", "hostname"],
    "format": "misp_standard",
    "output": [],
    "objects": ["passive-dns"],
    "analyst_data": False,
}
moduleconfig = ["limit"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "CERT.at Passive DNS",
    "description": "Retrieve passive DNS observations from the CERT.at restricted WHOIS service.",
    "module-type": ["expansion", "hover"],
    "requirements": ["pymisp", "CERT.at authorization and TCP access to pdns.cert.at:43"],
    "features": "Look up domains or reverse IP observations and preserve first and last dates from CERT.at records.",
    "references": [REFERENCE, FORMAT_REFERENCE],
    "input": "A domain, hostname or IP address.",
    "output": "Linked passive-dns objects.",
}


class PassiveDNSError(ValueError):
    pass


def _hostname(value, *, allow_wildcard=False):
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(
        (allow_wildcard and label == "*") or re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label)
        for label in name.split(".")
    ):
        raise PassiveDNSError("A valid DNS name is required.")
    return name


def _query(value, limit):
    deadline = time.monotonic() + TIMEOUT
    data = bytearray()
    with socket.create_connection((HOST, PORT), timeout=5) as conn:
        conn.settimeout(max(0.1, deadline - time.monotonic()))
        conn.sendall(f"  --limit {limit} {value}\r\n".encode("ascii"))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            conn.settimeout(remaining)
            chunk = conn.recv(8192)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > MAX_RESPONSE:
                raise PassiveDNSError("CERT.at returned more than 1 MiB.")
    return data.decode("utf-8")


def _records(text):
    if not text.strip():
        raise PassiveDNSError("CERT.at did not return a passive DNS response.")
    rows = []
    for block in re.split(r"\r?\n[ \t]*\r?\n", text):
        row = {}
        for line in block.splitlines():
            if match := re.fullmatch(r"([a-zA-Z0-9-]+):\s*(.*?)\s*", line.strip()):
                key = match[1].lower().replace("-", "")
                row[key] = match[2]
        if "rrtype" in row:
            rows.append(row)
    if not rows and not re.search(r"no match|returning\s+0\s+elements", text, re.IGNORECASE):
        raise PassiveDNSError("CERT.at returned an unrecognized passive DNS response.")
    return rows


def _soa(row):
    fields = ("rrprimary", "rrhostmaster", "rrserial", "rrrefresh", "rrretry", "rrexpire", "rrminimum")
    return " ".join(row[name] for name in fields) if all(row.get(name) for name in fields) else None


def _dns_record(row, value, reverse):
    kind = row["rrtype"].upper()
    if not re.fullmatch(r"[A-Z0-9]{1,16}", kind):
        raise PassiveDNSError("CERT.at returned an invalid DNS record type.")
    owner = row.get("rrname") or row.get("rrowner") or (None if reverse else value)
    answer = row.get("rraddress") or row.get("rrdname") or row.get("rdata")
    if kind == "SOA" and not answer:
        answer = _soa(row)
    if not owner or not answer:
        return None
    owner = _hostname(owner, allow_wildcard=True)
    if reverse:
        if kind not in ("A", "AAAA") or str(ip_address(answer)) != value:
            return None
    elif owner != value:
        return None
    first = observation_datetime(row.get("seenfirst"))
    last = observation_datetime(row.get("seenlast"))
    count = row.get("countrequested")
    return owner, kind, answer, first, last, int(count) if count and re.fullmatch(r"[0-9]{1,12}", count) else None


def _expand(event, source, value, reverse, limit, rows):
    seen = set()
    for row in rows:
        record = _dns_record(row, value, reverse)
        if record is None or record in seen:
            continue
        seen.add(record)
        owner, kind, answer, first, last, count = record
        obj = MISPObject("passive-dns")
        obj.comment = "CERT.at Passive DNS"
        for relation, field in (
            ("rrname", owner),
            ("rrtype", kind),
            ("rdata", answer),
            ("time_first", first),
            ("time_last", last),
            ("count", count),
            ("origin", HOST),
        ):
            if field is not None:
                obj.add_attribute(relation, value=field, to_ids=False)
        set_observation_window(obj, first, last)
        obj.add_reference(source["uuid"], "related-to")
        event.add_object(obj)
        if len(seen) == limit:
            break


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
            raise PassiveDNSError("A supported attribute with a UUID is required.")
        value = source["value"]
        if not isinstance(value, str) or not value or any(char.isspace() or ord(char) < 32 for char in value):
            raise PassiveDNSError("A valid DNS name or IP address is required.")
        reverse = source["type"] in IP_TYPES
        if reverse:
            address = ip_address(value)
            if getattr(address, "scope_id", None):
                raise PassiveDNSError("Scoped IPv6 addresses are unsupported.")
            value = str(address)
        else:
            value = _hostname(value)
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise PassiveDNSError("The config must be a JSON object.")
        limit = config.get("limit")
        if limit not in (None, "") and (not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100):
            raise PassiveDNSError("limit must be an integer from 1 to 100.")
        limit = int(limit) if limit not in (None, "") else 100
        event = MISPEvent()
        event.add_attribute(**source)
        _expand(event, source, value, reverse, limit, _records(_query(value, limit)))
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except PassiveDNSError as exc:
        return {"error": str(exc)}
    except OSError:
        return {"error": "Unable to query pdns.cert.at:43. Verify network access and CERT.at authorization."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid CERT.at passive DNS request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
