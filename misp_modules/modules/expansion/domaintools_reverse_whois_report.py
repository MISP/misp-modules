"""Retrieve a DomainTools Reverse WHOIS report through the paid API mode."""

import json
import os
import re
from uuid import UUID

import requests
from pymisp import MISPEvent

from misp_modules.lib.domaintools_iris import _value

from . import check_input_attribute
from .domaintools_reverse import CONTACT_TYPES, ReverseError, _add, _request

REFERENCE = "https://docs.domaintools.com/api/lookups/reverse-whois/"
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
mispattributes = {
    "topics": ["Domains and WHOIS"],
    "input": list(CONTACT_TYPES),
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "domain-ip"],
    "analyst_data": False,
}
moduleconfig = ["api_key", "username", "scope", "purchase", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "DomainTools Reverse WHOIS Report",
    "description": "Retrieve the DomainTools report for an explicitly selected WHOIS registrant term.",
    "module-type": ["expansion"],
    "requirements": ["pymisp", "requests", "DomainTools account entitled to Reverse WHOIS reports"],
    "features": (
        "Requests a current or historic Reverse WHOIS report using DomainTools purchase mode. "
        "Enable purchases on the module server and in the module configuration."
    ),
    "references": [REFERENCE],
    "input": "One WHOIS registrant name, email or telephone attribute.",
    "output": "Linked domain-ip objects and a report annotation with available provider counts.",
}


def _mapping(event, source, report, scope, limit):
    rows = report.get("domains")
    if not isinstance(rows, list) or not all(isinstance(row, str) for row in rows):
        raise ReverseError("DomainTools returned an invalid Reverse WHOIS report. Check the account before retrying.")
    added = set()
    for raw in rows:
        try:
            domain = _value("domain", raw)
        except ValueError:
            continue
        if domain in added:
            continue
        added.add(domain)
        _add(event, source, "domain-ip", "Reverse WHOIS report match", [("domain", domain)])
        if len(added) == limit:
            break
    context = {key: report[key] for key in ("domain_count", "report_price", "report_cost") if key in report}
    context.update(scope=scope, report_rows=len(rows), returned_domains=len(added))
    _add(
        event,
        source,
        "annotation",
        "Reverse WHOIS report",
        [("ref", REFERENCE), ("text", json.dumps(context, sort_keys=True))],
    )


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        source = request["attribute"]
        if not isinstance(source, dict) or not check_input_attribute(source) or source["type"] not in CONTACT_TYPES:
            raise ReverseError("A supported registrant attribute with a UUID is required.")
        UUID(source["uuid"])
        value = _value(source["type"], source["value"])
        if len(value) > 512 or "|" in value:
            raise ReverseError("Enter a single registrant term of at most 512 characters.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise ReverseError("The config must be a JSON object.")
        if os.environ.get("MISP_DOMAINTOOLS_ALLOW_REVERSE_WHOIS_PURCHASES") != "1":
            raise ReverseError("Enable MISP_DOMAINTOOLS_ALLOW_REVERSE_WHOIS_PURCHASES to request reports.")
        purchase = config.get("purchase")
        if purchase is not True and (not isinstance(purchase, str) or purchase.strip().lower() != "true"):
            raise ReverseError(
                "Set purchase=true to request a report. DomainTools Reverse Lookups offers a quote mode."
            )
        scope = config.get("scope") or "current"
        if scope not in ("current", "historic"):
            raise ReverseError("scope must be current or historic.")
        limit = config.get("max_results")
        if limit not in (None, "") and (not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100):
            raise ReverseError("max_results must be an integer from 1 to 100.")
        limit = int(limit) if limit not in (None, "") else 25
        event = MISPEvent()
        event.add_attribute(**source)
        report = _request(
            "/v1/reverse-whois/",
            {"format": "json", "mode": "purchase", "terms": value, "scope": scope},
            config,
            max_response_bytes=MAX_RESPONSE_BYTES,
        )
        _mapping(event, source, report, scope, limit)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except ReverseError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "The DomainTools report response was not confirmed. Check the account before retrying."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid DomainTools report request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
