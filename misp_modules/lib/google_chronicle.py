"""Read-only Google Security Operations requests and MISP object helpers."""

import json
import os
import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

CONFIG = ["project", "location", "instance", "access_token"]
TYPES = {
    "domain": "DOMAIN_NAME",
    "hostname": "HOSTNAME",
    "ip-src": "ASSET_IP_ADDRESS",
    "ip-dst": "ASSET_IP_ADDRESS",
    "email-src": "EMAIL",
    "email-dst": "EMAIL",
    "md5": "HASH_MD5",
    "sha1": "HASH_SHA1",
    "sha256": "HASH_SHA256",
}
HASHES = {"md5": 32, "sha1": 40, "sha256": 64}


class ChronicleError(Exception):
    """Only raise with safe messages suitable for the user."""


def segment(value):
    if not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.=-]{0,511}", value):
        raise ChronicleError("Supply a single Chronicle resource ID.")
    return value


def normalize(kind, value):
    if not isinstance(value, str) or not re.fullmatch(r"[!-~]{1,4096}", value):
        raise ValueError
    if kind in HASHES:
        if len(value) != HASHES[kind] or not re.fullmatch("[a-fA-F0-9]+", value):
            raise ValueError
        return value.lower()
    if kind in ("ip-src", "ip-dst"):
        if "%" in value:
            raise ValueError
        return str(ip_address(value))
    if kind in ("hostname", "domain"):
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]{0,252}", value):
            raise ValueError
        return value.lower()
    if kind in ("email-src", "email-dst") and not re.fullmatch(r"[^@]+@[^@]+", value):
        raise ValueError
    if kind == "url":
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None or parts.port == 0:
            raise ValueError
    return value


def _token(config, parent):
    token = config.get("access_token")
    if not token:
        # Never use the service identity for a caller-selected tenant.
        if os.environ.get("GOOGLE_CHRONICLE_ADC_INSTANCE") != parent:
            raise ChronicleError("Configure an OAuth access token or enable ADC for this instance.")
        try:
            import google.auth
            from google.auth.exceptions import GoogleAuthError
            from google.auth.transport.requests import Request
        except ImportError:
            raise ChronicleError("Install google-auth for Chronicle ADC.") from None
        try:
            credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
            credentials.refresh(Request())
            token = credentials.token
        except GoogleAuthError:
            raise ChronicleError("Could not obtain Chronicle credentials.") from None
    if not isinstance(token, str) or not re.fullmatch("[!-~]+", token):
        raise ChronicleError("Provide a Google OAuth access token without the Bearer prefix.")
    return token


class Client:
    def __init__(self, config):
        self.config = config
        location = config["location"]
        if not re.fullmatch("[a-z][a-z0-9-]{0,48}", location):
            raise ChronicleError("Provide a Google SecOps location such as us or europe-west2.")
        self.parent = (
            f"projects/{segment(config['project'])}/locations/{location}/instances/{segment(config['instance'])}"
        )
        self.origin = f"https://{location}-chronicle.googleapis.com"
        self.token = None
        self.partial = False
        self.calls = 0

    def request(self, route, params=None, *, version="v1", body=None):
        self.calls += 1
        if self.calls > 12:
            raise ChronicleError("Chronicle request limit exceeded. No partial results returned.")
        if self.token is None:
            self.token = _token(self.config, self.parent)
        url = f"{self.origin}/{version}/{self.parent}{route}"
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/json"}
        options = dict(headers=headers, timeout=(5, 20), allow_redirects=False)
        if body is None:
            response = requests.get(url, params=params, **options)
        elif route == "/iocs:find":
            # The exact IOC lookup is a read operation with a JSON request body.
            response = requests.post(url, json=body, **options)
        else:
            raise ValueError
        if response.status_code != 200:
            raise ChronicleError(f"Chronicle returned HTTP {response.status_code}.")
        data = response.json()
        if not isinstance(data, dict) or "error" in data:
            raise ValueError
        return data

    def detail(self, collection, value, **kwargs):
        path = f"/{collection}/{segment(value)}"
        result = self.request(path, **kwargs)
        if result.get("name") != self.parent + path:
            raise ChronicleError("Chronicle returned a different resource.")
        return result

    def pages(self, route, key, *, version="v1", **params):
        tokens = set()
        for _ in range(5):
            data = self.request(route, dict(params, pageSize=40), version=version)
            yield from rows(data, key)
            token = data.get("nextPageToken")
            if not token:
                return
            if not isinstance(token, str) or token in tokens:
                raise ChronicleError("Unexpected Chronicle pagination token.")
            tokens.add(token)
            params["pageToken"] = token
        self.partial = True


def rows(data, key):
    result = data.get(key, [])
    if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
        raise ValueError
    return result


def interval(prefix="timeRange"):
    end = datetime.now(timezone.utc)
    return {f"{prefix}.startTime": (end - timedelta(days=7)).isoformat(), f"{prefix}.endTime": end.isoformat()}


def entity_query(kind, value):
    return {"fieldAndValue.valueType": TYPES[kind], "fieldAndValue.value": value, **interval()}


def seen(*sources, point=None):
    for source in sources:
        if source:
            for a, b in (("firstSeen", "lastSeen"), ("firstSeenTime", "lastSeenTime"), ("first_seen", "last_seen")):
                if source.get(a) or source.get(b):
                    return observation_datetime(source.get(a)), observation_datetime(source.get(b))
    instant = observation_datetime(point)
    return instant, instant


def obj(template, fields, times=(None, None), comment=None):
    item = MISPObject(template, strict=True)
    if comment:
        item.comment = comment
    set_observation_window(item, *times)
    for relation, value in fields:
        if value is None or value == "":
            continue
        if type(value) not in (str, int, float) or len(str(value)) > 16384:
            raise ValueError
        attr = item.add_attribute(relation, value=str(value), to_ids=False)
        set_observation_window(attr, *times)
    if not item.attributes:
        raise ValueError
    return item


def summary(data, *keys):
    return "\n".join(
        f"{key}: {data[key]}" for key in keys if type(data.get(key)) in (str, int, float, bool) and data[key] != ""
    )


def report(title, details, times=(None, None), identifier=None):
    return obj("report", [("title", title), ("summary", details), ("case-number", identifier)], times)


def expand(q, kinds, lookup):
    if q is False:
        return False
    try:
        req = json.loads(q)
        source = req["attribute"]
        kind = source["type"]
        if kind not in kinds or not isinstance(source["uuid"], str):
            raise ValueError
        UUID(source["uuid"])
        value = normalize(kind, source["value"])
        event = MISPEvent()
        original = event.add_attribute(**source)
        client = Client(req["config"])
        for item in lookup(client, kind, value):
            if len(event.objects) >= 300:
                client.partial = True
                break
            item.add_reference(original.uuid, "related-to")
            event.add_object(item)
        if client.partial or not event.objects:
            message = "Chronicle results are incomplete." if client.partial else "No matching Chronicle data returned."
            note = obj("annotation", [("text", message)])
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        data = json.loads(event.to_json())
        return {"results": {k: data[k] for k in ("Attribute", "Object")}}
    except ChronicleError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Chronicle request failed."}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError, OverflowError):
        return {"error": "Invalid Chronicle lookup, configuration or response."}
