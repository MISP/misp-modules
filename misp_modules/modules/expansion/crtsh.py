import json
import re

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://crt.sh/"
MAX_BYTES = 4 * 1024 * 1024
mispattributes = {"input": ["domain", "hostname"], "format": "misp_standard"}
moduleconfig = ["include_subdomains", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "crt.sh Certificate Transparency Lookup",
    "description": "Find certificates recorded for a domain or hostname in Certificate Transparency logs.",
    "module-type": ["expansion", "hover"],
    "logo": "",
    "requirements": ["requests", "pymisp"],
    "features": (
        "Look up a DNS name through crt.sh. include_subdomains is false by default. max_results defaults to 25 "
        "(1-100 unique certificate entries). X.509 objects retain the recorded issuer, subject names and validity. "
        "Observation dates come from CT entry timestamps within the response."
    ),
    "references": [API_URL, "https://letsencrypt.org/docs/ct-logs/"],
    "input": "A domain or hostname attribute.",
    "output": "Linked X.509 certificate objects with crt.sh entry URLs and log observation dates.",
}


class CrtshError(ValueError):
    pass


def _hostname(value):
    name = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in name.split(".")):
        raise CrtshError("A valid DNS name is required for crt.sh lookup.")
    return name


def _search(query):
    with requests.get(
        API_URL, params={"q": query, "output": "json"}, timeout=(5, 25), allow_redirects=False, stream=True
    ) as response:
        if response.status_code != 200:
            raise CrtshError(f"crt.sh returned HTTP {response.status_code}.")
        data = bytearray()
        for chunk in response.iter_content(chunk_size=65536):
            if len(data) + len(chunk) > MAX_BYTES:
                raise CrtshError("crt.sh results exceeded the response size limit.")
            data.extend(chunk)
    rows = json.loads(data)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise CrtshError("crt.sh returned an invalid certificate list.")
    return rows


def _settings(config):
    subdomains = str(config.get("include_subdomains") or "false").strip().lower()
    if subdomains not in ("true", "false"):
        raise CrtshError("include_subdomains must be true or false.")
    limit = config.get("max_results")
    if limit is None or limit == "":
        limit = 25
    if not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100:
        raise CrtshError("max_results must be an integer from 1 to 100.")
    return subdomains == "true", int(limit)


def _matching_names(row, name, subdomains):
    names = row.get("name_value")
    if not isinstance(names, str):
        return []
    result = []
    for raw in names.splitlines():
        raw = raw.strip()
        wildcard = raw.startswith("*.")
        try:
            host = _hostname(raw.removeprefix("*."))
        except (CrtshError, UnicodeError):
            continue
        if (not wildcard and host == name) or (subdomains and (host == name or host.endswith(f".{name}"))):
            result.append(f"*.{host}" if wildcard else host)
    return result


def _certificate_rows(rows, name, subdomains, limit):
    certificates = {}
    for row in rows:
        cert_id = row.get("id", row.get("min_cert_id"))
        if type(cert_id) is not int or cert_id < 1:
            continue
        names = _matching_names(row, name, subdomains)
        if not names or (cert_id not in certificates and len(certificates) >= limit):
            continue
        certificate = certificates.setdefault(cert_id, {"row": row, "names": set(), "first": [], "last": []})
        certificate["names"].update(names)
        if (first := observation_datetime(row.get("min_entry_timestamp"))) is not None:
            certificate["first"].append(first)
        if (entry := observation_datetime(row.get("entry_timestamp"))) is not None:
            certificate["first"].append(entry)
            certificate["last"].append(entry)
    return certificates


def _expand(event, attribute, name, config):
    subdomains, limit = _settings(config)
    rows = _search(name)
    if subdomains:
        rows.extend(_search(f"%.{name}"))
    for cert_id, certificate in _certificate_rows(rows, name, subdomains, limit).items():
        row = certificate["row"]
        obj = MISPObject("x509")
        obj.comment = "Certificate Transparency records from crt.sh"
        obj.add_attribute("uri", value=f"{API_URL}?id={cert_id}", to_ids=False)
        for dns_name in sorted(certificate["names"]):
            obj.add_attribute("dns_names", value=dns_name, to_ids=False)
        for relation, field in (
            ("issuer", "issuer_name"),
            ("serial-number", "serial_number"),
            ("subject-common-name", "common_name"),
        ):
            if isinstance(value := row.get(field), str) and value.strip():
                obj.add_attribute(relation, value=value, to_ids=False)
        for relation, field in (("validity-not-before", "not_before"), ("validity-not-after", "not_after")):
            if (value := observation_datetime(row.get(field))) is not None:
                obj.add_attribute(relation, value=value, to_ids=False)
        set_observation_window(obj, min(certificate["first"], default=None), max(certificate["last"], default=None))
        obj.add_reference(attribute["uuid"], "related-to")
        event.add_object(obj)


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
            or not isinstance(attribute["value"], str)
        ):
            raise CrtshError("A domain or hostname attribute with a UUID is required.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise CrtshError("The config must be a JSON object.")
        name = _hostname(attribute["value"])
        event = MISPEvent()
        event.add_attribute(**attribute)
        _expand(event, attribute, name, config)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except CrtshError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "crt.sh request failed or timed out."}
    except (ValueError, TypeError, KeyError):
        return {"error": "Invalid crt.sh request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
