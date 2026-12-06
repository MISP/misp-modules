import json
import os
import re
from ipaddress import ip_address
from urllib.parse import quote, urlsplit

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

REFERENCE = (
    "https://help.splunk.com/en/splunk-enterprise/rest-api-reference/9.1/search-endpoints/search-endpoint-descriptions"
)
IP_TYPES = ("ip-src", "ip-dst")
DNS_TYPES = ("domain", "hostname")
HASH_TYPES = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
RESULT_FIELDS = ("count", "event_id", "source", "sourcetype", "level")
MAX_BODY = 4 * 1024 * 1024
JOB_ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,255}")
mispattributes = {"input": [*IP_TYPES, *DNS_TYPES, "url", *HASH_TYPES], "format": "misp_standard"}
moduleconfig = ["max_rows", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Splunk Saved Search Results",
    "description": "Correlate an observable with completed results of an administrator-selected Splunk saved search.",
    "module-type": ["expansion", "hover"],
    "requirements": ["pymisp", "requests", "Read access to an existing Splunk search job"],
    "features": "Read archived job results, match input values locally and return linked observation annotations.",
    "references": [REFERENCE],
    "input": "A domain, hostname, IP address, URL or sample hash.",
    "output": "Linked annotations for matching Splunk result rows.",
}


class SplunkError(ValueError):
    pass


def _value(kind, value):
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 4096
        or any(char.isspace() or ord(char) < 32 for char in value)
    ):
        raise SplunkError("A valid observable is required.")
    if kind in IP_TYPES:
        address = ip_address(value)
        if getattr(address, "scope_id", None):
            raise SplunkError("Scoped IPv6 addresses are unsupported.")
        return str(address)
    if kind in DNS_TYPES:
        try:
            name = value.removesuffix(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise SplunkError("A valid DNS name is required.") from exc
        if len(name) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")
        ):
            raise SplunkError("A valid DNS name is required.")
        return name
    if kind == "url":
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
            raise SplunkError("A valid HTTP or HTTPS URL is required.")
        return value
    if not re.fullmatch(rf"[0-9a-fA-F]{{{HASH_TYPES[kind]}}}", value):
        raise SplunkError(f"Invalid {kind.upper()} hash.")
    return value.lower()


def _connection():
    base = os.environ.get("MISP_SPLUNK_ES_URL", "").strip().rstrip("/")
    url = urlsplit(base)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.port == 0
        or url.username is not None
        or url.path
        or url.query
        or url.fragment
        or any(ord(char) <= 32 or ord(char) == 127 or char in "<>\\" for char in base)
    ):
        raise SplunkError("Set MISP_SPLUNK_ES_URL to the HTTPS management origin.")
    headers = {"Accept": "application/json"}
    token = os.environ.get("MISP_SPLUNK_ES_TOKEN")
    if token:
        if not re.fullmatch(r"[!-~]{1,8192}", token):
            raise SplunkError("MISP_SPLUNK_ES_TOKEN must be a valid Splunk bearer token.")
        headers["Authorization"] = f"Bearer {token}"
        auth = None
    else:
        username, password = (os.environ.get(name) for name in ("MISP_SPLUNK_ES_USERNAME", "MISP_SPLUNK_ES_PASSWORD"))
        if not username or not password:
            raise SplunkError("Configure Splunk token or basic authentication on the module server.")
        auth = (username, password)
    app = os.environ.get("MISP_SPLUNK_SEARCH_APP", "search")
    owner = os.environ.get("MISP_SPLUNK_SEARCH_OWNER", "nobody")
    name = os.environ.get("MISP_SPLUNK_SEARCH_NAME", "")
    field = os.environ.get("MISP_SPLUNK_SEARCH_FIELD", "observable")
    if not all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", part) for part in (app, owner, field)):
        raise SplunkError("Configure valid Splunk app, owner and observable field names.")
    if name.strip() in ("", ".", "..") or len(name) > 150 or any(ord(char) < 32 or char in "/\\" for char in name):
        raise SplunkError("Set MISP_SPLUNK_SEARCH_NAME to the saved search name.")
    return f"{base}/servicesNS/{owner}/{app}", quote(name, safe=""), field, headers, auth


def _get(url, headers, auth, params, timeout=(5, 15)):
    with requests.get(
        url,
        headers=headers,
        auth=auth,
        params={"output_mode": "json", **params},
        timeout=timeout,
        stream=True,
        allow_redirects=False,
    ) as response:
        if response.status_code != 200:
            raise SplunkError(f"Splunk returned HTTP {response.status_code}. Check saved search and job permissions.")
        data = bytearray()
        for chunk in response.iter_content(chunk_size=8192):
            data.extend(chunk)
            if len(data) > MAX_BODY:
                raise SplunkError("The Splunk response exceeded 4 MiB.")
    payload = json.loads(data)
    if not isinstance(payload, dict):
        raise SplunkError("Splunk returned an invalid response document.")
    return payload


def _latest_job(history):
    entries = history.get("entry")
    if not isinstance(entries, list):
        raise SplunkError("Splunk returned invalid saved search history.")
    completed = []
    for entry in entries[:20]:
        if not isinstance(entry, dict) or not isinstance(content := entry.get("content"), dict):
            continue
        if content.get("isDone") not in (True, "1") or content.get("isFailed") in (True, "1"):
            continue
        name = entry.get("name")
        if isinstance(name, str) and JOB_ID.fullmatch(name):
            stamp = observation_datetime(entry.get("published")) or observation_datetime(content.get("start"))
            completed.append((stamp.timestamp() if stamp else 0, name))
    if not completed:
        raise SplunkError("No completed Splunk job was found in the saved search history.")
    return max(completed)[1]


def _setting(config, name, default, maximum):
    value = config.get(name)
    if value in ("", None):
        return default
    if not re.fullmatch(r"[0-9]{1,4}", str(value)) or not 1 <= int(value) <= maximum:
        raise SplunkError(f"{name} must be an integer from 1 to {maximum}.")
    return int(value)


def _observe(event, source, kind, value, field, sid, rows, limit):
    kept = 0
    for row in rows:
        try:
            if not isinstance(row, dict) or _value(kind, row.get(field)) != value:
                continue
        except ValueError:
            continue
        report = MISPObject("annotation")
        report.comment = "Splunk saved search observation"
        report.add_attribute("ref", value=REFERENCE, to_ids=False)
        details = {"sid": sid, "observable_field": field}
        details.update({key: row[key] for key in RESULT_FIELDS if isinstance(row.get(key), (int, float, str))})
        report.add_attribute("text", value=json.dumps(details, sort_keys=True), to_ids=False, disable_correlation=True)
        first = observation_datetime(row.get("first_seen"))
        last = observation_datetime(row.get("last_seen"))
        if first is None and last is None:
            first = last = observation_datetime(row.get("_time"))
        set_observation_window(report, first, last)
        report.add_reference(source["uuid"], "related-to")
        event.add_object(report)
        kept += 1
        if kept == limit:
            break


def _lookup(q, select_job):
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
            raise SplunkError("A supported attribute with a UUID is required.")
        kind = source["type"]
        value = _value(kind, source["value"])
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise SplunkError("The config must be a JSON object.")
        max_rows = _setting(config, "max_rows", 250, 1000)
        limit = _setting(config, "max_results", 25, 100)
        base, search, field, headers, auth = _connection()
        sid = select_job(base, search, headers, auth, config)
        data = _get(f"{base}/search/v2/jobs/{quote(sid, safe='')}/results", headers, auth, {"count": max_rows})
        rows = data.get("results")
        if not isinstance(rows, list) or data.get("preview") in (True, "true", "1"):
            raise SplunkError("Splunk returned invalid or preview-only job results.")
        event = MISPEvent()
        event.add_attribute(**source)
        _observe(event, source, kind, value, field, sid, rows[:max_rows], limit)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except SplunkError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Splunk saved search request failed."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid Splunk saved search request or response."}


def _archived_job(base, search, headers, auth, config):
    history = _get(f"{base}/saved/searches/{search}/history", headers, auth, {"count": 20})
    return _latest_job(history)


def handler(q=False):
    return _lookup(q, _archived_job)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
