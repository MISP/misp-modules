import json
import re
from ipaddress import ip_address

import requests
from pymisp import MISPEvent, MISPObject

from . import check_input_attribute

BASE_URL = "https://api.dnsdumpster.com/domain"
RECORD_TYPES = ("a", "aaaa", "cname", "mx", "ns", "txt")
mispattributes = {
    "topics": ["DNS and passive DNS", "Domains and WHOIS"],
    "input": ["domain", "hostname"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "dns-record", "domain-ip"],
    "analyst_data": False,
}
moduleconfig = ["apikey", "page", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "DNSDumpster Lookup",
    "description": "Retrieve recorded domain and DNS relationships through the DNSDumpster API.",
    "module-type": ["expansion", "hover"],
    "logo": "",
    "requirements": ["requests", "pymisp", "DNSDumpster API key"],
    "features": (
        "Look up existing DNSDumpster domain records through the authenticated domain API. Page defaults to 1. "
        "max_results defaults to 50 and limits the returned objects (1-200). Results preserve DNS record types, "
        "host and IP relationships, and reported ASN and country context."
    ),
    "references": ["https://dnsdumpster.com/developer/"],
    "input": "A domain or hostname attribute.",
    "output": "Linked domain-ip, dns-record and annotation objects.",
}


class DNSDumpsterError(ValueError):
    pass


def _hostname(value):
    if not isinstance(value, str):
        raise DNSDumpsterError("A DNS hostname is required.")
    name = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in name.split(".")):
        raise DNSDumpsterError("A valid DNS hostname is required.")
    return name


def _setting(config, key, default, limit):
    value = config.get(key)
    if value is None or value == "":
        return default
    if not re.fullmatch(r"[0-9]{1,3}", str(value)) or not 1 <= int(value) <= limit:
        raise DNSDumpsterError(f"{key} must be an integer from 1 to {limit}.")
    return int(value)


def _get(name, config, page):
    key = config.get("apikey")
    if not isinstance(key, str) or not re.fullmatch(r"[!-~]+", key.strip()):
        raise DNSDumpsterError("A DNSDumpster API key is required.")
    response = requests.get(
        f"{BASE_URL}/{name}",
        params={"page": page},
        headers={"X-API-Key": key.strip(), "Accept": "application/json"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise DNSDumpsterError(f"DNSDumpster returned HTTP {response.status_code}.")
    data = response.json()
    if not isinstance(data, dict) or data.get("error") or not any(kind in data for kind in RECORD_TYPES):
        raise DNSDumpsterError("DNSDumpster returned an invalid domain response.")
    return data


def _domain_ip(host, kind, row):
    value = row.get("ip")
    if not isinstance(value, str):
        raise DNSDumpsterError("DNSDumpster returned a host address without an IP string.")
    address = ip_address(value)
    if getattr(address, "scope_id", None):
        raise DNSDumpsterError("DNSDumpster returned a scoped IPv6 address.")
    obj = MISPObject("domain-ip")
    obj.comment = f"DNSDumpster {kind.upper()} host and address"
    obj.add_attribute("domain", value=host, to_ids=False)
    obj.add_attribute("ip", value=str(address), to_ids=False)
    if isinstance(ptr := row.get("ptr"), str) and ptr.strip():
        obj.add_attribute("hostname", value=_hostname(ptr), to_ids=False)
    context = {k: row[k] for k in ("asn", "asn_name", "asn_range", "country", "country_code") if k in row}
    if context:
        obj.add_attribute("text", value=json.dumps(context, sort_keys=True), to_ids=False, disable_correlation=True)
    return obj


def _objects(name, data):
    for kind in RECORD_TYPES:
        records = data.get(kind, [])
        if not isinstance(records, list):
            raise DNSDumpsterError("DNSDumpster returned a malformed DNS record list.")
        for row in records:
            if kind == "txt":
                if not isinstance(row, str) or not row.strip():
                    raise DNSDumpsterError("DNSDumpster returned a malformed TXT record.")
                dns = MISPObject("dns-record")
                dns.add_attribute("queried-domain", value=name, to_ids=False)
                dns.add_attribute("txt-record", value=row, to_ids=False)
                yield dns
                continue
            if not isinstance(row, dict) or not isinstance(row.get("ips", []), list):
                raise DNSDumpsterError("DNSDumpster returned a malformed host record.")
            host = _hostname(row.get("host"))
            addresses = row.get("ips", [])
            if not addresses:
                context = MISPObject("annotation")
                context.add_attribute(
                    "text", value=f"DNSDumpster {kind.upper()} host: {host}", to_ids=False, disable_correlation=True
                )
                yield context
            for item in addresses:
                if not isinstance(item, dict):
                    raise DNSDumpsterError("DNSDumpster returned a malformed host address.")
                yield _domain_ip(host, kind, item)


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
            raise DNSDumpsterError("A domain or hostname attribute with a UUID is required.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise DNSDumpsterError("The config must be a JSON object.")
        name = _hostname(attribute["value"])
        page = _setting(config, "page", 1, 200)
        limit = _setting(config, "max_results", 50, 200)
        data = _get(name, config, page)
        event = MISPEvent()
        event.add_attribute(**attribute)
        for index, obj in enumerate(_objects(name, data)):
            if index >= limit:
                context = MISPObject("annotation")
                context.add_attribute(
                    "text",
                    value=f"DNSDumpster page {page} exceeded the {limit}-object limit.",
                    to_ids=False,
                    disable_correlation=True,
                )
                context.add_reference(attribute["uuid"], "describes")
                event.add_object(context)
                break
            obj.add_reference(attribute["uuid"], "related-to")
            event.add_object(obj)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except DNSDumpsterError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "DNSDumpster request failed or returned invalid JSON."}
    except (ValueError, TypeError, KeyError):
        return {"error": "Invalid DNSDumpster lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
