import json
import re
from ipaddress import ip_address
from urllib.parse import quote

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from . import check_input_attribute

API_URL = "https://a.hunt.io"
PROFILE_URL = "https://app.hunt.io"
DOMAIN_SECTIONS = ("domain", "tags", "whois")
MAX_SERVICES = 20
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
IP_TYPES = ("ip-src", "ip-dst")

mispattributes = {"input": [*IP_TYPES, "domain", "hostname"], "format": "misp_standard"}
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
        " registration observations with provider timestamps when available. The annotation links to the Hunt.io"
        " profile and records per-section status for domain lookups. Each IP report includes up to 20 services."
    ),
    "references": ["https://a.hunt.io/", "https://hunt.io/support/api"],
    "input": "An ip-src, ip-dst, domain, or hostname MISP attribute.",
    "output": "A non-IDS annotation linked to the source attribute, with observed context and a Hunt.io profile link.",
}


class HuntError(ValueError):
    """A diagnostic safe to show without credentials or provider error bodies."""


def _lookup_value(attribute):
    value = attribute["value"]
    if not isinstance(value, str) or not value.strip():
        raise HuntError("A nonempty IP address, domain, or hostname is required.")
    value = value.strip()
    if attribute["type"] in IP_TYPES:
        try:
            address = ip_address(value)
        except ValueError:
            raise HuntError("A valid IPv4 or IPv6 address is required.") from None
        if "%" in value:
            raise HuntError("IPv6 zone identifiers are not supported.")
        return "ip", str(address)

    try:
        domain = value.removesuffix(".").encode("idna").decode("ascii").lower()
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
    return "domain", domain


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
    dns = _fields(domain.get("dns") if isinstance(domain, dict) else None, "a", "aaaa", "cname", "mx", "ns")
    if dns:
        observations["dns"] = dns
    if available.get("tags"):
        observations["tags"] = available["tags"]
    whois = _fields(
        available.get("whois"), "CreateDate", "UpdateDate", "ExpiryDate", "DomainRegistrarName", "whois_source"
    )
    if whois:
        observations["whois"] = whois
    if not observations and any(status not in (200, 204, 404) for status in statuses.values()):
        raise HuntError("One or more Hunt.io domain sections were unavailable and returned no observations.")
    if observations and statuses:
        observations["section_status"] = statuses
    return observations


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
        if kind == "ip" and "timeframeDays" in data:
            observations["timeframe_days"] = data["timeframeDays"]

        annotation = MISPObject("annotation", strict=True)
        annotation.comment = "Hunt.io infrastructure observations"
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
        annotation.add_reference(attribute["uuid"], "describes")
        event.add_object(annotation)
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
