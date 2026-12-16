import hmac
import json
import re
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from urllib.parse import quote

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.domaintools_iris import _value
from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_ORIGIN = "https://api.domaintools.com"
REFERENCE = "https://docs.domaintools.com/api/lookups/"
IP_TYPES = ("ip-src", "ip-dst")
DNS_TYPES = ("domain", "hostname")
CONTACT_TYPES = (
    "email-src",
    "email-dst",
    "target-email",
    "whois-registrant-email",
    "whois-registrant-name",
    "whois-registrant-phone",
)
MODES = {
    "reverse_ip": (*IP_TYPES, *DNS_TYPES),
    "reverse_nameserver": DNS_TYPES,
    "reverse_ip_whois": IP_TYPES,
    "reverse_whois_quote": CONTACT_TYPES,
}
mispattributes = {
    "topics": ["Domains and WHOIS"],
    "input": [*IP_TYPES, *DNS_TYPES, *CONTACT_TYPES],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "domain-ip", "whois"],
    "analyst_data": False,
}
moduleconfig = ["api_key", "username", "mode", "scope", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "DomainTools Reverse Lookups",
    "description": "Retrieve reverse IP, nameserver or IP WHOIS context from DomainTools.",
    "module-type": ["expansion", "hover"],
    "requirements": ["pymisp", "requests", "DomainTools Enterprise API key"],
    "features": (
        "Supports Reverse IP and Host Domains, Reverse Name Server, cached IP WHOIS and Reverse WHOIS quote. "
        "Returns structured objects and preserves archived IP WHOIS record dates."
    ),
    "references": [REFERENCE],
    "input": "A domain, hostname, IP address or WHOIS registrant attribute.",
    "output": "Linked domain-ip, whois and annotation objects.",
}


class ReverseError(ValueError):
    pass


def _lookup(mode, kind, value, limit, config):
    params = {"format": "json"}
    if mode == "reverse_whois_quote":
        path = "/v1/reverse-whois/"
        scope = config.get("scope") or "current"
        if scope not in ("current", "historic"):
            raise ReverseError("scope must be current or historic.")
        params.update(mode="quote", terms=value, scope=scope)
    elif mode == "reverse_ip_whois":
        path = "/v1/reverse-ip-whois/"
        params["ip"] = value
    else:
        endpoint = (
            "name-server-domains"
            if mode == "reverse_nameserver"
            else ("host-domains" if kind in IP_TYPES else "reverse-ip")
        )
        path = f"/v1/{quote(value, safe='')}/{endpoint}/"
        params["limit"] = limit

    return _request(path, params, config)


def _request(path, params, config, *, max_response_bytes=None):
    key = config.get("api_key")
    if not isinstance(key, str) or not re.fullmatch(r"[!-~]{1,2048}", key):
        raise ReverseError("A valid DomainTools api_key is required.")
    username = config.get("username")
    headers = {"Accept": "application/json"}
    if username in (None, ""):
        headers["X-Api-Key"] = key
    else:
        if not isinstance(username, str) or not re.fullmatch(r"[!-~]{1,2048}", username):
            raise ReverseError("username must be a string without whitespace.")
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        signature = hmac.new(key.encode(), f"{username}{now}{path}".encode(), "sha256").hexdigest()
        params.update(api_username=username, timestamp=now, signature=signature)
    response = requests.get(
        f"{API_ORIGIN}{path}",
        params=params,
        headers=headers,
        timeout=(5, 20),
        allow_redirects=False,
        stream=max_response_bytes is not None,
    )
    try:
        if response.status_code != 200:
            raise ReverseError(
                f"DomainTools returned HTTP {response.status_code}. Check credentials and endpoint entitlement."
            )
        if max_response_bytes is None:
            data = response.json()
        else:
            body = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                if len(body) + len(chunk) > max_response_bytes:
                    raise ReverseError("The DomainTools report exceeded the response size limit.")
                body.extend(chunk)
            data = json.loads(body)
    finally:
        response.close()
    if not isinstance(data, dict) or not isinstance(report := data.get("response"), dict):
        raise ReverseError("DomainTools returned an invalid response envelope.")
    return report


def _add(event, source, kind, comment, fields, observed=None):
    obj = MISPObject(kind)
    obj.comment = f"DomainTools {comment}"
    for relation, value in fields:
        if isinstance(value, str) and value:
            obj.add_attribute(relation, value=value, to_ids=False, disable_correlation=relation == "text")
    set_observation_window(obj, observed, observed)
    obj.add_reference(source["uuid"], "related-to")
    event.add_object(obj)


def _reverse_ip(event, source, value, report, limit):
    rows = report.get("ip_addresses")
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        raise ReverseError("DomainTools returned invalid reverse IP results.")
    matches = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("domain_names", []), list):
            raise ReverseError("DomainTools returned an invalid IP record.")
        address = str(ip_address(row["ip_address"]))
        if source["type"] in IP_TYPES and address != value:
            raise ReverseError("DomainTools returned reverse IP results for a different address.")
        for raw in row.get("domain_names", []):
            domain = _value("domain", raw)
            pair = (domain, address)
            if pair in matches:
                continue
            matches.add(pair)
            _add(event, source, "domain-ip", "reverse IP association", [("domain", domain), ("ip", address)])
            if len(matches) == limit:
                return


def _reverse_nameserver(event, source, value, report, limit):
    info = report.get("name_server")
    if not isinstance(info, dict) or _value("hostname", info.get("hostname")) != value:
        raise ReverseError("DomainTools did not confirm the queried nameserver.")
    matches = set()
    for section, role in (("primary_domains", "Primary"), ("secondary_domains", "Secondary")):
        domains = report.get(section, [])
        if not isinstance(domains, list):
            raise ReverseError("DomainTools returned invalid nameserver results.")
        for raw in domains:
            domain = _value("domain", raw)
            match = (domain, role)
            if match in matches:
                continue
            matches.add(match)
            _add(
                event,
                source,
                "domain-ip",
                "reverse nameserver association",
                [
                    ("domain", domain),
                    ("text", f"{role} nameserver match for {value}"),
                ],
            )
            if len(matches) == limit:
                return


def _ip_whois(event, source, value, report):
    raw_range = report.get("range")
    if not isinstance(raw_range, str):
        raise ReverseError("DomainTools did not return an allocated network range.")
    network = ip_network(raw_range)
    if ip_address(value) not in network:
        raise ReverseError("DomainTools returned IP WHOIS for a network that does not contain the input address.")
    context = {key: report[key] for key in ("record_ip", "server", "country", "ip_from", "ip_to") if key in report}
    _add(
        event,
        source,
        "whois",
        "archived IP WHOIS",
        [
            ("ip-address", str(network)),
            ("registrant-org", report.get("organization")),
            ("text", report.get("whois_record")),
            ("comment", json.dumps(context)),
        ],
        report.get("record_date"),
    )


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
            raise ReverseError("A supported attribute with a UUID is required.")
        kind = source["type"]
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise ReverseError("The config must be a JSON object.")
        mode = config.get("mode") or ("reverse_whois_quote" if kind in CONTACT_TYPES else "reverse_ip")
        if not isinstance(mode, str) or kind not in MODES.get(mode, ()):
            raise ReverseError("The lookup mode does not support the supplied attribute type.")
        value = _value(kind, source["value"])
        if kind in IP_TYPES and getattr(ip_address(value), "scope_id", None):
            raise ReverseError("Scoped IPv6 addresses are unsupported.")
        if kind in CONTACT_TYPES and (len(value) > 512 or "|" in value):
            raise ReverseError("Enter a single registrant term of at most 512 characters.")
        limit = config.get("max_results")
        if limit not in (None, "") and (not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100):
            raise ReverseError("max_results must be an integer from 1 to 100.")
        limit = int(limit) if limit not in (None, "") else 25
        report = _lookup(mode, kind, value, limit, config)
        event = MISPEvent()
        event.add_attribute(**source)
        if mode == "reverse_ip":
            _reverse_ip(event, source, value, report, limit)
        elif mode == "reverse_nameserver":
            _reverse_nameserver(event, source, value, report, limit)
        elif mode == "reverse_ip_whois":
            _ip_whois(event, source, value, report)
        else:
            if not isinstance(report.get("domain_count"), dict):
                raise ReverseError("DomainTools returned an invalid Reverse WHOIS quote.")
            quote_data = {key: report[key] for key in ("domain_count", "report_price", "report_cost") if key in report}
            _add(
                event,
                source,
                "annotation",
                "Reverse WHOIS quote",
                [("text", json.dumps(quote_data)), ("ref", REFERENCE)],
            )
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except ReverseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "DomainTools reverse lookup failed or returned invalid JSON."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid DomainTools reverse lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
