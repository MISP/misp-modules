import json
import re
from ipaddress import ip_address
from urllib.parse import quote
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://graph.microsoft.com/v1.0/security/threatIntelligence/hosts"
REFERENCE = "https://learn.microsoft.com/graph/api/resources/security-threatintelligence-overview"
COLLECTIONS = {
    "passiveDns",
    "passiveDnsReverse",
    "components",
    "cookies",
    "trackers",
    "hostPairs",
    "childHostPairs",
    "parentHostPairs",
    "sslCertificates",
}
DNS_MODES = {"passiveDns", "passiveDnsReverse"}
IP_TYPES = ("ip-src", "ip-dst")
mispattributes = {
    "input": [*IP_TYPES, "domain", "hostname"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "passive-dns", "whois", "x509"],
    "analyst_data": False,
    "whois_creation_date": True,
}
moduleconfig = ["token", "tenant_id", "client_id", "client_secret", "mode", "max_results", "record_type"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Microsoft Graph Threat Intelligence",
    "description": "Enrich an IP address or hostname using Microsoft Graph threat intelligence host records.",
    "module-type": ["expansion", "hover"],
    "requirements": ["requests", "pymisp", "Microsoft Graph ThreatIntelligence.Read.All"],
    "features": (
        "Supports passive DNS, hostname reputation, WHOIS, host pairs, components, cookies, trackers and SSL "
        "certificate observations through Microsoft Graph v1.0."
    ),
    "references": [REFERENCE],
    "input": "A domain, hostname, IPv4 address or IPv6 address.",
    "output": "Linked passive-dns, whois, x509 or annotation objects.",
}


class GraphTIError(ValueError):
    pass


def _hostname(value):
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")
    ):
        raise GraphTIError("A valid DNS name is required.")
    return name


def _request(method, endpoint, **options):
    response = requests.request(method, endpoint, timeout=(5, 20), allow_redirects=False, **options)
    if response.status_code != 200:
        raise GraphTIError(
            f"Microsoft returned HTTP {response.status_code}. Check token permissions and endpoint entitlement."
        )
    data = response.json()
    if not isinstance(data, dict):
        raise GraphTIError("Microsoft returned an invalid response.")
    return data


def _token(config):
    if token := config.get("token"):
        if isinstance(token, str) and re.fullmatch(r"[!-~]{1,16384}", token):
            return token
        raise GraphTIError("The token must be a nonempty string without whitespace.")
    tenant, client, secret = (config.get(key) for key in ("tenant_id", "client_id", "client_secret"))
    if not all(isinstance(value, str) and value for value in (tenant, client, secret)):
        raise GraphTIError("Configure a Graph token or tenant ID, client ID and client secret.")
    tenant = str(UUID(tenant))
    client = str(UUID(client))
    result = _request(
        "POST",
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data={
            "client_id": client,
            "client_secret": secret,
            "grant_type": "client_credentials",
            "scope": "https://graph.microsoft.com/.default",
        },
    )
    token = result.get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,16384}", token):
        raise GraphTIError("Microsoft did not return a usable Graph access token.")
    return token


def _child(row, field):
    return row[field] if isinstance(row.get(field), dict) else {}


def _add(event, source, template, label, fields, row):
    obj = MISPObject(template)
    obj.comment = f"Microsoft Graph Threat Intelligence {label}"
    for relation, value in fields:
        if value is not None and value != "" and not isinstance(value, (dict, list)):
            obj.add_attribute(relation, value=value, to_ids=False, disable_correlation=relation == "text")
    set_observation_window(obj, row.get("firstSeenDateTime"), row.get("lastSeenDateTime"))
    obj.add_reference(source["uuid"], "related-to")
    event.add_object(obj)


def _mapping(mode, value, row):
    if mode in DNS_MODES:
        owner = _child(row, "parentHost").get("id")
        answer = _child(row, "artifact").get("id")
        record_type = row.get("recordType")
        if all(isinstance(field, str) and field for field in (owner, answer, record_type)):
            return "passive-dns", [
                ("rrname", owner),
                ("rdata", answer),
                ("rrtype", record_type),
                ("time_first", observation_datetime(row.get("firstSeenDateTime"))),
                ("time_last", observation_datetime(row.get("lastSeenDateTime"))),
                ("origin", "Microsoft Graph Threat Intelligence"),
            ]
    if mode == "whois":
        registrar, registrant = (_child(row, field) for field in ("registrar", "registrant"))
        fields = [
            ("domain", value),
            ("registrar", registrar.get("organization") or registrar.get("name")),
            ("registrant-name", registrant.get("name")),
            ("registrant-org", registrant.get("organization")),
            ("registrant-email", registrant.get("email")),
            ("registrant-phone", registrant.get("telephone")),
            ("creation-date", observation_datetime(row.get("registrationDateTime"))),
            ("modification-date", observation_datetime(row.get("lastUpdateDateTime"))),
            ("expiration-date", observation_datetime(row.get("expirationDateTime"))),
        ]
        for nameserver in row.get("nameservers") or []:
            if isinstance(nameserver, dict):
                fields.append(("nameserver", _child(nameserver, "host").get("id")))
        return "whois", fields
    if mode == "sslCertificates":
        cert = _child(row, "sslCertificate")
        fingerprint = cert.get("sha1")
        if isinstance(fingerprint, str) and re.fullmatch(r"[a-fA-F0-9]{40}", fingerprint):
            return "x509", [
                ("x509-fingerprint-sha1", fingerprint.lower()),
                ("serial-number", cert.get("serialNumber")),
                ("validity-not-before", observation_datetime(cert.get("issueDateTime"))),
                ("validity-not-after", observation_datetime(cert.get("expirationDateTime"))),
                ("text", json.dumps(row, sort_keys=True)),
            ]
    return "annotation", [("text", json.dumps(row, sort_keys=True)), ("ref", REFERENCE)]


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
            raise GraphTIError("A supported attribute with a UUID is required.")
        kind, value = source["type"], source["value"]
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise GraphTIError("The config must be a JSON object.")
        if not isinstance(value, str) or not value:
            raise GraphTIError("A valid IP address or DNS name is required.")
        if kind in IP_TYPES:
            address = ip_address(value)
            if getattr(address, "scope_id", None):
                raise GraphTIError("Scoped IPv6 addresses are unsupported.")
            value = str(address)
        else:
            value = _hostname(value)
        mode = config.get("mode") or ("passiveDnsReverse" if kind in IP_TYPES else "passiveDns")
        if not isinstance(mode, str) or mode not in COLLECTIONS | {"reputation", "whois"}:
            raise GraphTIError("Unknown Microsoft Threat Intelligence lookup mode.")
        if mode == "whois" and kind in IP_TYPES:
            raise GraphTIError("The Microsoft WHOIS endpoint requires a domain or hostname.")
        limit = config.get("max_results")
        if limit in ("", None):
            limit = 25
        if not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100:
            raise GraphTIError("max_results must be an integer from 1 to 100.")
        params = {"$top": int(limit)} if mode in DNS_MODES else {}
        if mode == "passiveDns":
            record_type = config.get("record_type")
            if record_type in (None, ""):
                record_type = "A"
            if not isinstance(record_type, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", record_type):
                raise GraphTIError("record_type must be a single DNS record type such as A, AAAA or CNAME.")
            params["$filter"] = f"recordType eq '{record_type.upper()}'"
        payload = _request(
            "GET",
            f"{API_URL}/{quote(value, safe='')}/{mode}",
            headers={"Authorization": f"Bearer {_token(config)}", "Accept": "application/json"},
            params=params or None,
        )
        rows = payload.get("value") if mode in COLLECTIONS else [payload]
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise GraphTIError("Microsoft Graph returned an unexpected host record.")
        event = MISPEvent()
        event.add_attribute(**source)
        for row in rows[: int(limit)]:
            template, fields = _mapping(mode, value, row)
            _add(event, source, template, mode, fields, row)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except GraphTIError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Microsoft Graph request failed or returned invalid JSON."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid Microsoft Threat Intelligence lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
