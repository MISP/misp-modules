import json
import re
from ipaddress import ip_address, ip_network
from urllib.parse import quote

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://freeapi.robtex.com"
IP_TYPES = ("ip-src", "ip-dst")
DNS_TYPES = ("domain", "hostname")
SECTIONS = {"act": "Active DNS", "acth": "Active DNS history", "pas": "Passive DNS", "pash": "Passive DNS history"}
MAX_BODY = 2 * 1024 * 1024
mispattributes = {
    "topics": ["DNS and passive DNS", "Network infrastructure"],
    "input": [*IP_TYPES, *DNS_TYPES],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "asn", "domain-ip", "passive-dns"],
    "analyst_data": False,
}
moduleconfig = ["mode", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Robtex",
    "description": "Look up Robtex passive DNS observations or network information.",
    "module-type": ["expansion", "hover"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Domains and hostnames default to forward passive DNS; IP addresses default to reverse passive DNS. "
        "Set mode to ip_info for Robtex IP information, including DNS and ASN data. max_results defaults to 25 "
        "(1–100). The module uses existing Robtex data and preserves provider observation times."
    ),
    "references": ["https://freeapi.robtex.com/api/"],
    "input": "A domain, hostname or IP address.",
    "output": "Linked passive-dns, domain-ip, asn or annotation objects.",
}


class RobtexError(ValueError):
    pass


def _hostname(value):
    name = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(
        re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label) for label in name.split(".")
    ):
        raise RobtexError("A valid DNS name is required.")
    return name


def _target(attribute, config):
    value = attribute["value"]
    is_ip = attribute["type"] in IP_TYPES
    mode = config.get("mode") or ("reverse" if is_ip else "forward")
    if mode not in (("reverse", "ip_info") if is_ip else ("forward",)):
        raise RobtexError("Use forward for domain names or reverse or ip_info for IP addresses.")
    if is_ip:
        address = ip_address(value.strip())
        if getattr(address, "scope_id", None):
            raise RobtexError("Robtex does not support scoped IPv6 addresses.")
        value = str(address)
    else:
        value = _hostname(value)
    endpoint = "ipquery" if mode == "ip_info" else f"pdns/{mode}"
    return value, mode, f"{API_URL}/{endpoint}/{quote(value, safe='')}"


def _download(url):
    with requests.get(url, timeout=(5, 20), stream=True, allow_redirects=False) as response:
        if response.status_code in (204, 404):
            return b"", ""
        if response.status_code != 200:
            raise RobtexError(f"Robtex returned HTTP {response.status_code}.")
        body = bytearray()
        for chunk in response.iter_content(chunk_size=16384):
            body.extend(chunk)
            if len(body) > MAX_BODY:
                raise RobtexError("Robtex returned more than 2 MiB of data.")
        return bytes(body), response.headers.get("Content-Type", "").partition(";")[0].strip().lower()


def _add_object(event, attribute, template, comment, fields, first=None, last=None):
    obj = MISPObject(template)
    obj.comment = comment
    for relation, value in fields.items():
        if value is not None and value != "":
            obj.add_attribute(relation, value=value, to_ids=False)
    set_observation_window(obj, first, last)
    obj.add_reference(attribute["uuid"], "related-to")
    event.add_object(obj)


def _passive_dns(event, attribute, body, content_type, mode, value, limit):
    rows = (
        json.loads(body)
        if content_type == "application/json" or body.lstrip().startswith(b"[")
        else (json.loads(line) for line in body.splitlines() if line.strip())
    )
    if isinstance(rows, dict):
        rows = [rows]
    seen = set()
    for row in rows:
        record_type, name, answer = (row.get(field) for field in ("rrtype", "rrname", "rrdata"))
        if not all(isinstance(field, str) for field in (record_type, name, answer)) or not record_type or not name:
            raise RobtexError("Robtex returned an invalid passive DNS record.")
        try:
            matches = _hostname(name) == value if mode == "forward" else str(ip_address(answer)) == value
        except ValueError:
            continue
        if not matches:
            continue
        first, last = (observation_datetime(row.get(field)) for field in ("time_first", "time_last"))
        count = row.get("count")
        key = (record_type, name, answer, first, last)
        if key in seen:
            continue
        seen.add(key)
        _add_object(
            event,
            attribute,
            "passive-dns",
            "Robtex passive DNS",
            {
                "rrtype": record_type,
                "rrname": name,
                "rdata": answer,
                "count": count,
                "time_first": first,
                "time_last": last,
                "origin": API_URL,
            },
            first,
            last,
        )
        if len(seen) == limit:
            break


def _ip_info(event, attribute, body, value, url, limit):
    data = json.loads(body)
    if not isinstance(data, dict) or data.get("status") != "ok":
        raise RobtexError("Robtex returned invalid IP information.")
    if isinstance(asn := data.get("as"), int) and not isinstance(asn, bool) and 0 < asn <= 4294967295:
        route = data.get("bgproute")
        if route and ip_address(value) not in ip_network(route):
            raise RobtexError("Robtex returned a network that does not contain the queried IP.")
        _add_object(
            event,
            attribute,
            "asn",
            "Robtex network information",
            {
                "asn": f"AS{asn}",
                "name": data.get("asname"),
                "description": data.get("asdesc"),
                "subnet-announced": route,
            },
        )
    geo = {field: data[field] for field in ("city", "country", "whoisdesc", "routedesc") if data.get(field)}
    if geo:
        _add_object(event, attribute, "annotation", "Robtex IP information", {"text": json.dumps(geo), "ref": url})
    seen = set()
    for key, section in SECTIONS.items():
        for row in data.get(key, []):
            name = _hostname(row["o"])
            timestamp = observation_datetime(row.get("t"))
            record = (key, name, timestamp)
            if record in seen:
                continue
            seen.add(record)
            _add_object(
                event,
                attribute,
                "domain-ip",
                f"Robtex {section}",
                {"domain": name, "ip": value, "first-seen": timestamp, "last-seen": timestamp},
                timestamp,
                timestamp,
            )
            if len(seen) == limit:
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
            raise RobtexError("A supported attribute with a UUID is required.")
        if not isinstance(attribute["value"], str):
            raise RobtexError("A valid IP address or DNS name is required.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise RobtexError("The config must be a JSON object.")
        limit = config.get("max_results", 25)
        if limit in ("", None):
            limit = 25
        if not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100:
            raise RobtexError("max_results must be an integer from 1 to 100.")
        value, mode, url = _target(attribute, config)
        event = MISPEvent()
        event.add_attribute(**attribute)
        body, content_type = _download(url)
        if body:
            if mode == "ip_info":
                _ip_info(event, attribute, body, value, url, int(limit))
            else:
                _passive_dns(event, attribute, body, content_type, mode, value, int(limit))
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except RobtexError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Robtex request failed."}
    except (AttributeError, KeyError, TypeError, ValueError):
        return {"error": "Invalid Robtex lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
