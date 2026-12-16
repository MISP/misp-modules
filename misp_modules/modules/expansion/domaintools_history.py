import hmac
import json
import re
from datetime import datetime, timezone
from ipaddress import ip_address

import requests
from publicsuffixlist import PublicSuffixList
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.domaintools_iris import _value
from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://api.domaintools.com/v1"
WHOIS_DOC = "https://docs.domaintools.com/api/lookups/whois-history/"
HOSTING_DOC = "https://docs.domaintools.com/api/lookups/hosting-history/"
# WHOIS registration follows registry suffixes, including those with multiple labels.
_PSL = PublicSuffixList(only_icann=True)
mispattributes = {
    "topics": ["Domains and WHOIS"],
    "input": ["domain", "hostname"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "domain-ip", "whois"],
    "analyst_data": False,
}
moduleconfig = ["api_key", "username", "mode", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "DomainTools History",
    "description": "Retrieve historical WHOIS records or hosting observations from DomainTools.",
    "module-type": ["expansion", "hover"],
    "requirements": ["requests", "pymisp", "publicsuffixlist", "DomainTools Enterprise API key"],
    "features": "Returns dated WHOIS snapshots or dated IP and nameserver changes for a domain.",
    "references": [WHOIS_DOC, HOSTING_DOC],
    "input": "A domain name or hostname.",
    "output": "WHOIS snapshots, domain/IP observations and annotations linked to the source attribute.",
}


class HistoryError(ValueError):
    pass


def _fetch(domain, mode, limit, key, username):
    endpoint = "whois/history" if mode == "whois" else "hosting-history"
    params = {"format": "json"}
    if mode == "whois":
        params["limit"] = limit
    path = f"/{domain}/{endpoint}/"
    headers = {"Accept": "application/json"}
    if username:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        message = f"{username}{timestamp}/v1{path}".encode()
        signature = hmac.new(key.encode(), message, "sha256").hexdigest()
        params.update(api_username=username, timestamp=timestamp, signature=signature)
    else:
        headers["X-Api-Key"] = key
    response = requests.get(
        f"{API_URL}{path}",
        params=params,
        headers=headers,
        timeout=(5, 20),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise HistoryError(f"DomainTools history lookup returned HTTP {response.status_code}.")
    data = response.json()
    if not isinstance(data, dict) or not isinstance(report := data.get("response"), dict):
        raise HistoryError("DomainTools returned an invalid history response.")
    return report


def _rows(data, section):
    rows = data.get(section, [])
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise HistoryError(f"DomainTools returned invalid {section} records.")
    return rows


def _add(event, attribute, template, comment, fields, observed):
    obj = MISPObject(template)
    obj.comment = comment
    for relation, value in fields:
        if value is not None and value != "" and not isinstance(value, (dict, list)):
            obj.add_attribute(relation, value=value, to_ids=False)
    set_observation_window(obj, observed, observed)
    obj.add_reference(attribute["uuid"], "related-to")
    event.add_object(obj)


def _whois(event, source, domain, data, limit):
    for record in _rows(data, "history")[:limit]:
        if not isinstance(row := record.get("whois"), dict):
            raise HistoryError("DomainTools returned an invalid WHOIS snapshot.")
        registration = row.get("registration") or {}
        nameservers = row.get("name_servers") or []
        if not isinstance(registration, dict) or not isinstance(nameservers, list):
            raise HistoryError("DomainTools returned invalid WHOIS registration details.")
        fields = [
            ("domain", domain),
            ("registrant-name", row.get("registrant")),
            ("registrar", registration.get("registrar")),
            ("creation-date", observation_datetime(registration.get("created"))),
            ("modification-date", observation_datetime(registration.get("updated"))),
            ("expiration-date", observation_datetime(registration.get("expires"))),
            ("text", row.get("record")),
        ]
        for value in nameservers[:100]:
            fields.append(("nameserver", value))
        _add(event, source, "whois", "DomainTools archived WHOIS snapshot", fields, record.get("date"))


def _hosting(event, source, domain, data, limit):
    if data.get("domain_name") and _value("domain", data["domain_name"]) != domain:
        raise HistoryError("DomainTools returned history for a different domain.")
    for key in ("ip_history", "nameserver_history"):
        for record in _rows(data, key)[:limit]:
            if record.get("domain") and _value("domain", record["domain"]) != domain:
                continue
            observed = record.get("actiondate")
            context = {
                k: record[k]
                for k in ("action", "action_in_words", "pre_ip", "post_ip", "pre_mns", "post_mns")
                if k in record
            }
            if key == "ip_history" and record.get("post_ip"):
                address = str(ip_address(record["post_ip"]))
                _add(
                    event,
                    source,
                    "domain-ip",
                    "DomainTools hosting observation",
                    [("domain", domain), ("ip", address), ("text", json.dumps(context))],
                    observed,
                )
            else:
                _add(
                    event,
                    source,
                    "annotation",
                    "DomainTools hosting change",
                    [("text", json.dumps(context)), ("ref", HOSTING_DOC)],
                    observed,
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
            raise HistoryError("A domain or hostname attribute with a UUID is required.")
        domain = _value(source["type"], source["value"])
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise HistoryError("The config must be a JSON object.")
        key = config.get("api_key")
        if not isinstance(key, str) or not re.fullmatch(r"[!-~]{1,2048}", key):
            raise HistoryError("A DomainTools API key is required.")
        username = config.get("username")
        if username not in (None, "") and (
            not isinstance(username, str) or not re.fullmatch(r"[!-~]{1,2048}", username)
        ):
            raise HistoryError("username must be a string without whitespace.")
        mode = config.get("mode") or "whois"
        if mode not in ("whois", "hosting"):
            raise HistoryError("mode must be whois or hosting.")
        limit = config.get("max_results")
        if limit in ("", None):
            limit = 25
        if not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100:
            raise HistoryError("max_results must be an integer from 1 to 100.")
        if mode == "whois":
            domain = _PSL.privatesuffix(domain)
            if domain is None:
                raise HistoryError("WHOIS history requires a registered domain.")
        data = _fetch(domain, mode, int(limit), key, username)
        event = MISPEvent()
        event.add_attribute(**source)
        if mode == "whois":
            _whois(event, source, domain, data, int(limit))
        else:
            _hosting(event, source, domain, data, int(limit))
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except HistoryError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "DomainTools history request failed or returned invalid JSON."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid DomainTools history lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
