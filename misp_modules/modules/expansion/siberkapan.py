import json
from urllib.parse import urlsplit

import requests

from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

misperrors = {"error": "Error"}
IP_TYPES = ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port"]
DOMAIN_TYPES = ["domain", "hostname", "domain|ip", "url"]
mispattributes = {
    "topics": ["Blocklists and reputation"],
    "input": IP_TYPES + DOMAIN_TYPES,
    "format": "misp_standard",
    "output": ["text"],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.1",
    "author": "Oktay Alver",
    "description": (
        "Hover and expansion module to look up an IP address, a domain, a hostname or a URL in SiberKapan "
        "threat intelligence."
    ),
    "module-type": ["hover", "expansion"],
    "name": "SiberKapan Lookup",
    "logo": "",
    "requirements": [],
    "features": (
        "Queries the public SiberKapan API (no API key required). For an IP address it returns the threat score, "
        "the background noise score and class (mass scanning, focused, opportunistic), the breadth of activity "
        "across SiberKapan sensors (sensors, ports, active days in the last 90 days), observed attack types, first "
        "and last seen dates, ASN and country. For a domain, hostname or URL it returns the matching phishing and "
        "malware domain records, whether each match is on the exact host or on a parent domain, the category, the "
        "criticality level, the origin of the record (SiberKapan's own detection or USOM, the Turkish national "
        "CERT), DNS status and first and last seen dates."
    ),
    "references": [
        "https://siberkapan.org",
        "https://siberkapan.org/methodology",
        "https://siberkapan.org/phishing-feed",
    ],
    "input": (
        "An IP address attribute (ip-src, ip-dst, ip-src|port, ip-dst|port) or a domain, hostname, domain|ip or "
        "URL attribute."
    ),
    "output": "Text describing the SiberKapan record for the IP address, domain, hostname or URL.",
    "data-source": "external",
}
moduleconfig = []

API_URL = "https://siberkapan.org/api/v1/ip/{}"
DOMAIN_API_URL = "https://siberkapan.org/api/v1/domain"
USER_AGENT = "misp-modules-siberkapan/1.1"
CLASS_LABELS = {"mass": "mass scanning", "focused": "focused", "opportunistic": "opportunistic"}
SOURCE_LABELS = {"siberkapan": "SiberKapan detection", "usom": "USOM (Turkish national CERT)"}


def _get_value(request):
    attribute = request.get("attribute") or {}
    if attribute.get("value"):
        return attribute.get("type"), attribute["value"]
    for attr_type in mispattributes["input"]:
        if request.get(attr_type):
            return attr_type, request[attr_type]
    return None, None


def _is_domain_type(attr_type, value):
    if attr_type in DOMAIN_TYPES:
        return True
    if attr_type in IP_TYPES:
        return False
    # Unknown type: treat values with a scheme or letters in the host part as domains.
    host = value.split("|")[0]
    return "://" in host or any(c.isalpha() for c in host.replace(":", ""))


def _format_asn(asn, org):
    asn = str(asn).strip()
    if not asn.upper().startswith("AS"):
        asn = f"AS{asn}"
    return f"ASN: {asn} {org or ''}".strip()


def _report(request, value, lines, first_seen=None, last_seen=None):
    source = request.get("attribute") or {}
    if not source.get("uuid"):
        return {"results": [{"types": ["text"], "values": lines}]}
    obj = MISPObject("annotation", standalone=False)
    obj.comment = f"SiberKapan lookup for {value}"
    obj.add_attribute("text", value="\n".join(lines), to_ids=False, disable_correlation=True)
    obj.add_reference(source["uuid"], "describes")
    set_observation_window(obj, first_seen, last_seen)
    return {"results": {"Object": [json.loads(obj.to_json())]}}


def _get(url, **kwargs):
    try:
        return requests.get(url, timeout=10, headers={"User-Agent": USER_AGENT}, **kwargs), None
    except requests.RequestException as e:
        return None, f"SiberKapan API unreachable: {e}"


def _lookup_ip(request, value):
    ip = value.split("|")[0].strip()
    response, error = _get(API_URL.format(ip))
    if error:
        misperrors["error"] = error
        return misperrors

    if response.status_code == 404:
        return _report(request, ip, [f"{ip} is not listed in SiberKapan"])
    if response.status_code != 200:
        misperrors["error"] = f"SiberKapan API returned HTTP {response.status_code}"
        return misperrors

    data = response.json()
    lines = [f"SiberKapan threat score: {data.get('score')}/100"]
    noise = data.get("noise")
    if noise:
        lines.append(
            f"Background noise: {noise.get('noise_score')}/100 "
            f"({CLASS_LABELS.get(noise.get('noise_class'), noise.get('noise_class'))}), "
            f"{noise.get('sensors')} sensors, {noise.get('ports')} ports, "
            f"{noise.get('active_days')} active days in the last 90 days"
        )
    if data.get("attack_types"):
        lines.append("Attack types: " + ", ".join(sorted(data["attack_types"])))
    if data.get("sources"):
        lines.append("Observed by: " + ", ".join(sorted(data["sources"])))
    lines.append(f"First seen: {data.get('first_seen')} / Last seen: {data.get('last_seen')}")
    if data.get("asn"):
        lines.append(_format_asn(data["asn"], data.get("asn_org")))
    if data.get("country_code"):
        lines.append(f"Country: {data.get('country_code')}")
    if data.get("siberkapan_url"):
        lines.append(f"Details: {data['siberkapan_url']}")
    return _report(request, ip, lines, data.get("first_seen"), data.get("last_seen"))


def _url_hostname(url):
    # Only the hostname of a URL is sent, never its path, query string or credentials.
    value = url.strip()
    if "://" not in value:
        value = "//" + value
    try:
        hostname = urlsplit(value).hostname
    except ValueError:
        return None
    return hostname.rstrip(".").lower() if hostname else None


def _domain_query(attr_type, value):
    value = value.strip()
    if attr_type == "url" or "://" in value:
        return _url_hostname(value)
    if attr_type == "domain|ip" or "|" in value:
        value = value.split("|")[0].strip()
    return value


def _lookup_domain(request, attr_type, value):
    query = _domain_query(attr_type, value)
    if not query:
        misperrors["error"] = f"Could not extract a hostname from {value}"
        return misperrors
    response, error = _get(DOMAIN_API_URL, params={"q": query})
    if error:
        misperrors["error"] = error
        return misperrors
    if response.status_code == 400:
        misperrors["error"] = f"SiberKapan could not parse {query} as a domain, hostname or URL"
        return misperrors
    if response.status_code != 200:
        misperrors["error"] = f"SiberKapan API returned HTTP {response.status_code}"
        return misperrors

    data = response.json()
    matches = data.get("matches") or []
    if not data.get("listed") or not matches:
        return _report(request, query, [f"{query} is not listed in SiberKapan"])

    lines = []
    for match in matches:
        category = match.get("category_desc") or match.get("category") or "unknown category"
        source = SOURCE_LABELS.get(match.get("source"), match.get("source"))
        relation = "exact match" if match.get("match") == "exact" else "parent domain match"
        line = f"{match.get('indicator')} ({relation}): {category}"
        if match.get("criticality_level") is not None:
            line += f", criticality level {match['criticality_level']}"
        line += f", source: {source}"
        if match.get("dns_active"):
            line += ", DNS active"
        line += f", first seen {match.get('first_seen')}, last seen {match.get('last_seen')}"
        lines.append(line)
    if data.get("reference"):
        lines.append(f"Details: {data['reference']}")

    first_seen = min((m["first_seen"] for m in matches if m.get("first_seen")), default=None)
    last_seen = max((m["last_seen"] for m in matches if m.get("last_seen")), default=None)
    return _report(request, query, lines, first_seen, last_seen)


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    attr_type, value = _get_value(request)
    if not value:
        misperrors["error"] = "Missing IP address, domain, hostname or URL"
        return misperrors
    if _is_domain_type(attr_type, value):
        return _lookup_domain(request, attr_type, value)
    return _lookup_ip(request, value)


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
