import json
import re
from datetime import datetime
from ipaddress import ip_address

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://app.netlas.io/api"
REFERENCE = "https://docs.netlas.io/api-reference/"
PAGE_SIZE = 20
DEFAULT_LIMIT = 10
IP_TYPES = ("ip-src", "ip-dst")
DNS_TYPES = ("domain", "hostname")
FINGERPRINTS = {"sha256": 64, "sha1": 40, "md5": 32}
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DNS_RELATIONS = {"a": "a-record", "aaaa": "aaaa-record", "cname": "cname-record", "mx": "mx-record", "ns": "ns-record"}
CERTIFICATE_FIELDS = (
    "fingerprint_sha256",
    "fingerprint_sha1",
    "fingerprint_md5",
    "subject_dn",
    "issuer_dn",
    "serial_number",
    "signature_algorithm.name",
    "validity.start",
    "validity.end",
    "names",
)
SEARCH_FIELDS = {
    "responses": (
        ("ip", "host", "port", "protocol", "prot4", "scan_date", "@timestamp")
        + tuple(f"certificate.{field}" for field in CERTIFICATE_FIELDS)
    ),
    "domains": ("domain", "@timestamp", *DNS_RELATIONS),
    "certs": CERTIFICATE_FIELDS,
}

mispattributes = {
    "topics": ["Certificates and keys", "DNS and passive DNS", "Network infrastructure"],
    "input": [*IP_TYPES, *DNS_TYPES, *(f"x509-fingerprint-{algorithm}" for algorithm in FINGERPRINTS)],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "dns-record", "ip-port", "x509"],
    "analyst_data": False,
}
moduleconfig = {
    "api_key": "Required Netlas Bearer API key.",
    "max_results": "Maximum output per observation type (1–20, default 10).",
}
moduleinfo = {
    "version": "1",
    "author": "Alexandre Dulaunoy",
    "name": "Netlas Enrichment",
    "description": "Retrieve DNS, TLS certificate, and service observations for an exact indicator from Netlas.",
    "module-type": ["expansion"],
    "data-source": "external",
    "requirements": ["requests", "Netlas API key"],
    "features": (
        "Searches one page of stored public observations per applicable collection. Builds ip-port, dns-record,"
        " x509, and annotation objects with to_ids disabled. The annotation records coverage and partial errors."
    ),
    "references": [REFERENCE],
    "input": "An IP, domain, hostname, or X.509 SHA-256, SHA-1, or MD5 fingerprint attribute.",
    "output": "Template-backed MISP objects that reference the original attribute.",
}


class NetlasError(ValueError):
    """A diagnostic safe to show without request credentials or provider error bodies."""


def _ip(value):
    if isinstance(value, str) and "%" not in value:
        try:
            return ip_address(value.strip())
        except ValueError:
            return None


def _dns_name(value):
    if not isinstance(value, str):
        return None
    try:
        name = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = name.split(".")
    if len(name) <= 253 and len(labels) > 1 and not labels[-1].isdigit() and all(map(DNS_LABEL.fullmatch, labels)):
        return name


def _fingerprint(value, algorithm):
    if isinstance(value, str):
        normalized = value.strip().replace(":", "").lower()
        if re.fullmatch(r"[a-f0-9]{%d}" % FINGERPRINTS[algorithm], normalized):
            return normalized


def _query_plan(attribute):
    kind, value = attribute["type"], attribute["value"]
    if kind in IP_TYPES:
        address = _ip(value)
        if address is None:
            raise NetlasError("A valid IPv4 or IPv6 address is required.")
        if address.version == 6:
            return str(address), {"domains": "aaaa"}
        return str(address), {"responses": "ip", "domains": "a"}
    if kind in DNS_TYPES:
        domain = _dns_name(value)
        if domain is None:
            raise NetlasError("A valid domain or hostname is required.")
        return domain, {"responses": "host", "domains": "domain"}
    algorithm = kind.removeprefix("x509-fingerprint-")
    fingerprint = _fingerprint(value, algorithm)
    if fingerprint is None:
        raise NetlasError(f"A valid X.509 {algorithm.upper()} fingerprint is required.")
    field = f"certificate.fingerprint_{algorithm}"
    return fingerprint, {"responses": field, "certs": field}


def _limit(config):
    value = config.get("max_results")
    if value in (None, ""):
        return DEFAULT_LIMIT
    if not re.fullmatch(r"[0-9]{1,2}", str(value)) or not 1 <= int(value) <= PAGE_SIZE:
        raise NetlasError(f"max_results must be an integer from 1 to {PAGE_SIZE}.")
    return int(value)


def _search(collection, field, value, key):
    try:
        response = requests.get(
            f"{API_URL}/{collection}/",
            headers={"Authorization": f"Bearer {key}"},
            params={"q": f'{field}:"{value}"', "fields": ",".join(SEARCH_FIELDS[collection])},
            timeout=(4, 10),
            allow_redirects=False,
        )
    except requests.RequestException:
        raise NetlasError("Request failed or timed out.") from None
    if response.status_code != 200:
        hint = {
            401: " Check the API key.",
            402: " The API credit limit was reached.",
            403: " Check this collection's subscription permissions.",
            429: " The API rate limit or quota was reached.",
        }.get(response.status_code, "")
        raise NetlasError(f"HTTP {response.status_code}.{hint}")
    try:
        data = response.json()
    except ValueError:
        raise NetlasError("Invalid JSON response.") from None
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise NetlasError("Invalid search result envelope.")
    return items


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _values(value):
    if isinstance(value, str):
        return [value]
    return value if isinstance(value, list) else []


def _matches(collection, field, value, row):
    if field == "ip":
        return str(_ip(row.get(field))) == value
    if field in ("a", "aaaa"):
        return any(str(_ip(address)) == value for address in _values(row.get(field)))
    if field in ("host", "domain"):
        return _dns_name(row.get(field)) == value
    certificate = _mapping(row.get("certificate")) if collection == "responses" else row
    name = field.removeprefix("certificate.")
    return _fingerprint(certificate.get(name), name.removeprefix("fingerprint_")) == value


def _add_object(event, obj, source_uuid):
    obj.add_reference(source_uuid, "describes")
    event.add_object(obj)


def _timestamp(value):
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.removesuffix("Z") + "+00:00" if value.endswith("Z") else value)
        except ValueError:
            return None


def _add_text(obj, relation, value):
    if isinstance(value, str) and value.strip():
        obj.add_attribute(relation, value=value.strip(), to_ids=False, disable_correlation=True)


def _service(row):
    address, port = _ip(row.get("ip")), row.get("port")
    if address is None or type(port) is not int or not 1 <= port <= 65535:
        return None
    obj = MISPObject("ip-port", strict=True)
    obj.comment = "Netlas service observation"
    obj.add_attribute("ip", value=str(address), to_ids=False)
    obj.add_attribute("dst-port", value=port, to_ids=False)
    hostname = _dns_name(row.get("host"))
    if hostname:
        obj.add_attribute("hostname", value=hostname, to_ids=False)
    transport, protocol = row.get("prot4"), row.get("protocol")
    _add_text(obj, "protocol", transport or protocol)
    context = []
    if transport and isinstance(protocol, str) and protocol != transport:
        context.append(f"Application protocol {protocol}")
    scan_date = row.get("scan_date")
    scanned = _timestamp(scan_date)
    if scanned is not None:
        if len(scan_date) == 10:
            context.append(f"Netlas scan date {scan_date}")
        else:
            obj.add_attribute("last-seen", value=scanned, to_ids=False, disable_correlation=True)
        set_observation_window(obj, last=scanned)
    indexed = _timestamp(row.get("@timestamp"))
    if indexed is not None:
        context.append(f"Netlas indexed {indexed.isoformat()}")
    _add_text(obj, "text", "\n".join(context))
    return obj


def _certificate(record, fingerprints, limit):
    obj = MISPObject("x509", strict=True)
    obj.comment = "Netlas TLS certificate"
    for algorithm, value in fingerprints.items():
        obj.add_attribute(f"x509-fingerprint-{algorithm}", value=value, to_ids=False)
    for field, relation in (("subject_dn", "subject"), ("issuer_dn", "issuer"), ("serial_number", "serial-number")):
        _add_text(obj, relation, record.get(field))
    _add_text(obj, "signature_algorithm", _mapping(record.get("signature_algorithm")).get("name"))
    validity = _mapping(record.get("validity"))
    for field, relation in (("start", "validity-not-before"), ("end", "validity-not-after")):
        timestamp = _timestamp(validity.get(field))
        if timestamp is not None:
            obj.add_attribute(relation, value=timestamp, to_ids=False, disable_correlation=True)
    for name in dict.fromkeys(name for name in _values(record.get("names"))[:limit] if isinstance(name, str)):
        normalized = _dns_name(name.removeprefix("*."))
        if normalized:
            obj.add_attribute(
                "dns_names", value="*." + normalized if name.startswith("*.") else normalized, to_ids=False
            )
    return obj


def _dns_records(event, rows, reverse_field, indicator, limit, source_uuid):
    seen = set()
    for row in rows:
        domain = _dns_name(row.get("domain"))
        if domain is None:
            continue
        obj = MISPObject("dns-record", strict=True)
        obj.comment = "Netlas DNS observation"
        obj.add_attribute("queried-domain", value=domain, to_ids=False)
        indexed = _timestamp(row.get("@timestamp"))
        if indexed is not None:
            _add_text(obj, "text", f"Netlas indexed {indexed.isoformat()}")
        metadata_count = len(obj.attributes)
        for field, relation in DNS_RELATIONS.items():
            if reverse_field and field != reverse_field:
                continue
            for record in _values(row.get(field)):
                if field in ("a", "aaaa"):
                    address = _ip(record)
                    version = 4 if field == "a" else 6
                    value = str(address) if address is not None and address.version == version else None
                else:
                    if field == "mx" and isinstance(record, str):
                        parts = record.split(maxsplit=1)
                        if len(parts) == 2 and parts[0].isdigit():
                            record = parts[1]
                    value = _dns_name(record)
                key = (domain, relation, value)
                if not value or (reverse_field and value != indicator) or key in seen:
                    continue
                if len(seen) == limit:
                    if len(obj.attributes) > metadata_count:
                        _add_object(event, obj, source_uuid)
                    return True
                seen.add(key)
                obj.add_attribute(relation, value=value, to_ids=False)
        if len(obj.attributes) > metadata_count:
            _add_object(event, obj, source_uuid)
    return False


def _expand(event, source_uuid, indicator, plan, api_key, limit):
    coverage = {}
    rows_by_collection = {}
    for collection, field in plan.items():
        try:
            items = _search(collection, field, indicator, api_key)
        except NetlasError as exc:
            coverage[collection] = {"error": str(exc)}
            continue
        rows = [_mapping(_mapping(item).get("data")) for item in items[:PAGE_SIZE]]
        matching = [row for row in rows if _matches(collection, field, indicator, row)]
        rows_by_collection[collection] = matching[:limit]
        coverage[collection] = {
            "first_page_rows": len(items),
            "matched_rows_used": len(rows_by_collection[collection]),
            "limit_reached": len(items) >= PAGE_SIZE or len(matching) > limit,
        }

    responses = rows_by_collection.get("responses", [])
    cert_records = rows_by_collection.get("certs", []) + [_mapping(row.get("certificate")) for row in responses]
    certificates = {}
    certificate_limit_reached = False
    for record in cert_records:
        fingerprints = {
            algorithm: value
            for algorithm in FINGERPRINTS
            if (value := _fingerprint(record.get(f"fingerprint_{algorithm}"), algorithm))
        }
        if not fingerprints:
            continue
        identity = next(iter(fingerprints.items()))
        if identity in certificates:
            continue
        if len(certificates) == limit:
            certificate_limit_reached = True
            break
        obj = _certificate(record, fingerprints, limit)
        certificates[identity] = obj
        _add_object(event, obj, source_uuid)

    for row in responses:
        obj = _service(row)
        if obj is None:
            continue
        for algorithm in FINGERPRINTS:
            fingerprint = _fingerprint(_mapping(row.get("certificate")).get(f"fingerprint_{algorithm}"), algorithm)
            certificate = certificates.get((algorithm, fingerprint))
            if certificate is not None:
                obj.add_reference(certificate.uuid, "uses")
                break
        _add_object(event, obj, source_uuid)

    if "domains" in rows_by_collection:
        reverse = plan["domains"] if plan["domains"] in ("a", "aaaa") else None
        if _dns_records(event, rows_by_collection["domains"], reverse, indicator, limit, source_uuid):
            coverage["domains"]["record_limit_reached"] = True
    errors = [f"{collection}: {detail['error']}" for collection, detail in coverage.items() if "error" in detail]
    if not event.objects and errors:
        raise NetlasError("Netlas returned no usable observations. " + " ".join(errors))
    note = MISPObject("annotation", strict=True)
    note.comment = "Netlas lookup coverage"
    summary = {
        "collections": coverage,
        "max_results": limit,
        "observation_objects": len(event.objects),
        "certificate_limit_reached": certificate_limit_reached,
    }
    _add_text(note, "text", json.dumps(summary, indent=2, sort_keys=True))
    _add_text(note, "ref", REFERENCE)
    _add_object(event, note, source_uuid)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or not attribute["uuid"]:
            raise NetlasError("An attribute containing type, value and uuid is required.")
        if attribute["type"] not in mispattributes["input"]:
            raise NetlasError("Unsupported attribute type.")
        config = _mapping(request.get("config"))
        api_key = config.get("api_key")
        if not isinstance(api_key, str) or not api_key.strip():
            raise NetlasError("Configure a Netlas API key.")
        limit = _limit(config)
        indicator, plan = _query_plan(attribute)
        event = MISPEvent()
        event.add_attribute(**attribute)
        _expand(event, attribute["uuid"], indicator, plan, api_key.strip(), limit)
        result = json.loads(event.to_json())
        return {"results": {key: result[key] for key in ("Attribute", "Object")}}
    except NetlasError as exc:
        return {"error": str(exc)}
    except (ValueError, TypeError, PyMISPError):
        return {"error": "Invalid Netlas expansion request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
