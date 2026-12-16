"""Read-only TrendAI Vision One v3 client and MISP expansion helpers."""

import json
import os
import re
from ipaddress import ip_address
from urllib.parse import urljoin, urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

CONFIG = ["token"]
DEFAULT_URL = "https://api.xdr.trendmicro.com"
HASH_LENGTH = {"md5": 32, "sha1": 40, "sha256": 64}


class VisionOneError(Exception):
    """Raise only with messages safe to display in MISP."""


class Client:
    def __init__(self, config):
        # Only the service operator can select the regional API origin.
        self.origin = os.environ.get("TMV1_URL", DEFAULT_URL).strip().rstrip("/")
        parts = urlsplit(self.origin)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.path
            or parts.query
            or parts.fragment
            or parts.username is not None
            or parts.port == 0
            or "\\" in self.origin
        ):
            raise VisionOneError("Set TMV1_URL to the HTTPS origin of the regional Vision One API.")
        token = config.get("token")
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
            raise VisionOneError("Configure a Vision One token without the Bearer prefix.")
        self.headers = {"Authorization": "Bearer " + token, "Accept": "application/json", "User-Agent": "MISP modules"}
        self.partial = False

    def _get(self, url, params=None, query=None):
        headers = self.headers.copy()
        if query:
            headers["TMV1-Query"] = query
        response = requests.get(url, headers=headers, params=params, timeout=(5, 20), allow_redirects=False)
        if response.status_code != 200:
            raise VisionOneError(f"Vision One returned HTTP {response.status_code}.")
        data = response.json()
        if not isinstance(data, dict) or data.get("error") is not None:
            raise VisionOneError("Unexpected Vision One response.")
        return data

    def detail(self, path, identifier):
        result = self._get(f"{self.origin}/v3.0/{path}/{identifier}")
        if result.get("id") != identifier:
            raise VisionOneError("Vision One returned a different record.")
        return result

    def items(self, path, query=None, **params):
        base = f"{self.origin}/v3.0/{path}"
        # Inventory pages can use Trend's alternate path on the same regional API.
        allowed_urls = {base}
        if path == "eiqs/endpoints":
            allowed_urls.add(f"{self.origin}/public/eiqs/v3/query/endpoints")
        url = base
        visited = set()
        count = 0
        for _ in range(10):
            visited.add(url)
            data = self._get(url, params, query)
            rows = data["items"]
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise ValueError
            count += len(rows)
            if count > 1000:
                raise VisionOneError("Vision One returned over 1000 records. No partial results returned.")
            yield from rows
            link = data.get("nextLink")
            if link is None or link == "":
                if data.get("progressRate", 100) < 100:
                    self.partial = True
                return
            # Resolve query-only links against the page that returned them.
            url = urljoin(url, link)
            if url.split("?", 1)[0] not in allowed_urls or "#" in link or url in visited:
                raise VisionOneError("Unexpected or repeated Vision One continuation link.")
            params = None
        raise VisionOneError("Vision One exceeded ten pages. No partial results returned.")


def identifier(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}", value):
        raise VisionOneError("Supply a valid Vision One record ID.")
    return value


def normalize(kind, value):
    if not isinstance(value, str) or not re.fullmatch(r"[!-~]{1,4096}", value):
        raise ValueError
    if kind == "uuid":
        return str(UUID(value))
    if kind in HASH_LENGTH:
        if len(value) != HASH_LENGTH[kind] or not re.fullmatch("[a-fA-F0-9]+", value):
            raise ValueError
        return value.lower()
    if kind in ("ip-src", "ip-dst"):
        if "%" in value:
            raise ValueError
        return str(ip_address(value))
    if kind in ("hostname", "domain"):
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,252}", value):
            raise ValueError
        return value.lower()
    if kind == "url":
        parts = urlsplit(value)
        if parts.scheme not in ("https", "http") or not parts.hostname or parts.username is not None or parts.port == 0:
            raise ValueError
    if kind in ("email-src", "email-dst") and not re.fullmatch(r"[^@]+@[^@]+", value):
        raise ValueError
    return value


def values(value):
    if value is None or value == "":
        return []
    return value if isinstance(value, list) else [value]


def _time(value):
    # Vision One eventTime, firstSeen and lastSeen can be Unix milliseconds,
    # including numeric strings. Other API families use ISO 8601.
    if re.fullmatch(r"[0-9]{13}(?:\.[0-9]+)?", str(value)):
        value = float(value) / 1000
    return observation_datetime(value)


def window(row, point=None):
    for start, end in (
        ("firstSeen", "lastSeen"),
        ("first_seen", "last_seen"),
        ("firstSeenDateTime", "lastSeenDateTime"),
        ("firstSeenDateTimes", "lastSeenDateTimes"),
    ):
        if start in row or end in row:
            first = min(filter(None, map(_time, values(row.get(start)))), default=None)
            last = max(filter(None, map(_time, values(row.get(end)))), default=None)
            return first, last
    instant = _time(point)
    return instant, instant


def make_object(template, fields, times=(None, None), comment=None):
    obj = MISPObject(template, strict=True)
    if comment:
        obj.comment = comment
    set_observation_window(obj, *times)
    for relation, value in fields:
        if value is None or value == "":
            continue
        if type(value) not in (str, int, float) or len(str(value)) > 16384:
            raise ValueError
        attr = obj.add_attribute(relation, value=str(value), to_ids=False)
        set_observation_window(attr, *times)
    if not obj.attributes:
        raise ValueError
    return obj


def expand(q, kinds, lookup):
    if q is False:
        return False
    try:
        request = json.loads(q)
        source = request["attribute"]
        kind = source["type"]
        if kind not in kinds or not isinstance(source["uuid"], str):
            raise ValueError
        UUID(source["uuid"])
        value = normalize(kind, source["value"])
        event = MISPEvent()
        original = event.add_attribute(**source)
        client = Client(request.get("config") or {})
        for obj in lookup(client, kind, value):
            obj.add_reference(original.uuid, "related-to")
            event.add_object(obj)
        if client.partial or not event.objects:
            text = (
                "Vision One search incomplete. Results may be missing."
                if client.partial
                else "No matching Vision One records."
            )
            note = make_object("annotation", [("text", text)])
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except VisionOneError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Vision One request failed or returned invalid JSON."}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError, OverflowError):
        return {"error": "Invalid Vision One lookup or response."}
