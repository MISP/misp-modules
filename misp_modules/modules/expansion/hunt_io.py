import json
import re
from ipaddress import ip_address
from urllib.parse import quote

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://a.hunt.io"
PROFILE_URL = "https://app.hunt.io"
DOMAIN_SECTIONS = ("domain", "tags", "whois")
MAX_SERVICES = 20
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
IP_TYPES = ("ip-src", "ip-dst")
DNS_RELATIONS = {"a": "a-record", "aaaa": "aaaa-record", "cname": "cname-record", "mx": "mx-record", "ns": "ns-record"}
WHOIS_DATES = {"CreateDate": "creation-date", "UpdateDate": "modification-date", "ExpiryDate": "expiration-date"}

mispattributes = {
    "topics": ["Network infrastructure"],
    "input": [*IP_TYPES, "domain", "hostname"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "dns-record", "ip-port", "whois"],
    "analyst_data": False,
}
moduleconfig = {"api_key": "Required Hunt.io v3 Bearer API key."}
moduleinfo = {
    "version": "1",
    "author": "Alexandre Dulaunoy",
    "name": "Hunt.io Enrichment",
    "description": "Retrieve observed infrastructure context for an IP address or domain from Hunt.io API v3.",
    "module-type": ["expansion"],
    "data-source": "external",
    "requirements": ["requests", "Hunt.io API key"],
    "features": (
        "Looks up one IPv4 or IPv6 address, domain, or hostname. Returns selected IP, service, DNS, tag, and"
        " registration observations with provider timestamps when available. Uses the built-in ip-port, dns-record,"
        " and whois templates for matching observations. Each IP report includes up to 20 services."
    ),
    "references": ["https://a.hunt.io/", "https://hunt.io/support/api"],
    "input": "An ip-src, ip-dst, domain, or hostname MISP attribute.",
    "output": "Non-IDS MISP objects linked to the source attribute, including an annotation with the Hunt.io profile.",
}


class HuntError(ValueError):
    """A diagnostic safe to show without credentials or provider error bodies."""


def _dns_name(value):
    try:
        domain = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise HuntError("A valid DNS name is required.") from None
    labels = domain.split(".")
    if (
        len(domain) > 253
        or len(labels) < 2
        or labels[-1].isdigit()
        or not all(DNS_LABEL.fullmatch(label) for label in labels)
    ):
        raise HuntError("A valid DNS name is required.")
    return domain


def _lookup_value(attribute):
    value = attribute["value"]
    if not isinstance(value, str) or not value.strip():
        raise HuntError("A nonempty IP address, domain, or hostname is required.")
    if attribute["type"] not in IP_TYPES:
        return "domain", _dns_name(value)
    if "%" in value:
        raise HuntError("IPv6 zone identifiers are not supported.")
    try:
        return "ip", str(ip_address(value.strip()))
    except ValueError:
        raise HuntError("A valid IPv4 or IPv6 address is required.") from None


def _lookup(kind, value, api_key):
    payload = {kind: value}
    if kind == "domain":
        payload["include"] = list(DOMAIN_SECTIONS)
    try:
        response = requests.post(
            f"{API_URL}/enrichment/{kind}",
            headers={"Authorization": f"Bearer {api_key}"},
            json=payload,
            timeout=(5, 25),
            allow_redirects=False,
        )
    except requests.RequestException:
        raise HuntError("The Hunt.io request failed or timed out.") from None

    if response.status_code != 200:
        hint = {
            401: " Check the API key.",
            403: " Check API access and the API key's IP allowlist.",
            429: " The API rate limit or quota was reached.",
        }.get(response.status_code, "")
        raise HuntError(f"Hunt.io returned HTTP {response.status_code}.{hint}")
    try:
        envelope = response.json()
    except ValueError:
        raise HuntError("Hunt.io returned invalid JSON.") from None
    data = envelope.get("data") if isinstance(envelope, dict) and envelope.get("ok") is True else None
    if not isinstance(data, dict) or data.get("ok") is not True:
        raise HuntError("Hunt.io returned an unsuccessful or unexpected response.")
    return data


def _fields(record, *keys):
    if not isinstance(record, dict):
        return {}
    return {key: record[key] for key in keys if record.get(key) is not None}


def _ip_observations(data):
    row = data.get("row")
    if "row" not in data or (row is not None and not isinstance(row, dict)):
        raise HuntError("Hunt.io returned an invalid IP lookup result.")
    observations = _fields(row, "timestamp", "asn.number", "asn.name", "asn.domain", "geo.country", "geo.country_code")
    services = row.get("services", []) if row else []
    if isinstance(services, list):
        selected = [
            _fields(
                service,
                "service.port",
                "service.protocol",
                "service.first_seen",
                "service.last_seen",
                "http.headers.status.code",
                "tls.version",
                "malware.name",
            )
            for service in services[:MAX_SERVICES]
        ]
        if any(selected):
            observations["services"] = [service for service in selected if service]
        if len(services) > MAX_SERVICES:
            observations["service_count"] = len(services)
            observations["service_limit"] = MAX_SERVICES
    return observations


def _domain_observations(data):
    sections = data.get("results", {})
    upstream = data.get("upstream")
    if not isinstance(sections, dict) or (upstream is not None and not isinstance(upstream, dict)):
        raise HuntError("Hunt.io returned an invalid domain lookup result.")
    statuses = _fields(upstream, *DOMAIN_SECTIONS)
    available = {name: sections.get(name) for name in DOMAIN_SECTIONS if statuses.get(name, 200) == 200}
    domain = available.get("domain")
    observations = _fields(domain, "apex_domain", "timestamp", "first_seen", "last_seen")
    dns = _fields(domain.get("dns") if isinstance(domain, dict) else None, *DNS_RELATIONS)
    if dns:
        observations["dns"] = dns
    if available.get("tags"):
        observations["tags"] = available["tags"]
    whois = _fields(available.get("whois"), *WHOIS_DATES, "DomainName", "DomainRegistrarName", "whois_source")
    if whois:
        observations["whois"] = whois
    if not observations and any(status not in (200, 204, 404) for status in statuses.values()):
        raise HuntError("One or more Hunt.io domain sections were unavailable and returned no observations.")
    if observations and statuses:
        observations["section_status"] = statuses
    return observations


def _add_object(event, obj, source_uuid):
    obj.add_reference(source_uuid, "describes")
    event.add_object(obj)


def _add_date(obj, relation, value):
    timestamp = observation_datetime(value)
    if timestamp is not None:
        obj.add_attribute(relation, value=timestamp, to_ids=False, disable_correlation=True)


def _add_services(event, address, services, source_uuid):
    for service in services:
        port = service.get("service.port")
        if type(port) is not int or not 1 <= port <= 65535:
            continue
        obj = MISPObject("ip-port", strict=True)
        obj.comment = "Hunt.io observed service"
        obj.add_attribute("ip", value=address, to_ids=False)
        obj.add_attribute("dst-port", value=port, to_ids=False)
        protocol = service.get("service.protocol")
        if isinstance(protocol, str) and protocol:
            obj.add_attribute("protocol", value=protocol, to_ids=False, disable_correlation=True)
        _add_date(obj, "first-seen", service.get("service.first_seen"))
        _add_date(obj, "last-seen", service.get("service.last_seen"))
        set_observation_window(obj, service.get("service.first_seen"), service.get("service.last_seen"))
        _add_object(event, obj, source_uuid)


def _dns_record_value(record_type, value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    try:
        if record_type in ("a", "aaaa"):
            address = ip_address(value)
            version = 4 if record_type == "a" else 6
            return str(address) if address.version == version and "%" not in value else None
        if record_type == "mx":
            parts = value.split(maxsplit=1)
            if len(parts) == 2 and parts[0].isdigit():
                value = parts[1]
        return _dns_name(value)
    except ValueError:
        return None


def _add_dns_records(event, domain, dns, source_uuid):
    obj = MISPObject("dns-record", strict=True)
    obj.comment = "Hunt.io DNS observations"
    obj.add_attribute("queried-domain", value=domain, to_ids=False)
    for record_type, relation in DNS_RELATIONS.items():
        records = dns.get(record_type)
        if isinstance(records, str):
            records = [records]
        if not isinstance(records, list):
            continue
        values = dict.fromkeys(_dns_record_value(record_type, record) for record in records)
        for value in values:
            if value is not None:
                obj.add_attribute(relation, value=value, to_ids=False)
    if len(obj.attributes) > 1:
        _add_object(event, obj, source_uuid)


def _add_whois(event, whois, apex_domain, source_uuid):
    obj = MISPObject("whois", strict=True)
    obj.comment = "Hunt.io registration data"
    registrar = whois.get("DomainRegistrarName")
    if isinstance(registrar, str) and registrar:
        obj.add_attribute("registrar", value=registrar, to_ids=False)
    for field, relation in WHOIS_DATES.items():
        _add_date(obj, relation, whois.get(field))
    if not obj.attributes:
        return
    domain = _dns_record_value("domain", whois.get("DomainName")) or _dns_record_value("domain", apex_domain)
    if domain:
        obj.add_attribute("domain", value=domain, to_ids=False)
    if any(field.object_relation in ("domain", "registrar", "creation-date") for field in obj.attributes):
        _add_object(event, obj, source_uuid)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or not attribute["uuid"]:
            raise HuntError("An attribute containing type, value and uuid is required.")
        if attribute["type"] not in mispattributes["input"]:
            raise HuntError("Unsupported attribute type.")
        config = request.get("config")
        api_key = config.get("api_key") if isinstance(config, dict) else None
        if not isinstance(api_key, str) or not api_key.strip():
            raise HuntError("Configure a Hunt.io API key.")

        kind, value = _lookup_value(attribute)
        event = MISPEvent()
        event.add_attribute(**attribute)
        data = _lookup(kind, value, api_key.strip())
        observations = _ip_observations(data) if kind == "ip" else _domain_observations(data)
        if not observations:
            raise HuntError("Hunt.io returned no observations for this attribute.")
        source_uuid = attribute["uuid"]
        if kind == "ip":
            _add_services(event, value, observations.get("services", []), source_uuid)
            if "timeframeDays" in data:
                observations["timeframe_days"] = data["timeframeDays"]
        else:
            if observations.get("dns"):
                _add_dns_records(event, value, observations["dns"], source_uuid)
            if observations.get("whois"):
                _add_whois(event, observations["whois"], observations.get("apex_domain"), source_uuid)

        annotation = MISPObject("annotation", strict=True)
        annotation.comment = "Hunt.io infrastructure observations"
        if kind == "domain":
            set_observation_window(annotation, observations.get("first_seen"), observations.get("last_seen"))
        annotation.add_attribute(
            "text",
            value=json.dumps(observations, indent=2, sort_keys=True),
            to_ids=False,
            disable_correlation=True,
        )
        annotation.add_attribute(
            "ref",
            value=f"{PROFILE_URL}/{kind}/{quote(value, safe=':')}",
            to_ids=False,
            disable_correlation=True,
        )
        _add_object(event, annotation, source_uuid)
        result = json.loads(event.to_json())
        return {"results": {key: result[key] for key in ("Attribute", "Object")}}
    except HuntError as exc:
        return {"error": str(exc)}
    except (ValueError, TypeError, PyMISPError):
        return {"error": "Invalid Hunt.io expansion request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
