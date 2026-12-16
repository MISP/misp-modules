"""Read-only ESET Connect client and MISP object helpers."""

import json
import re
import time
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

CONFIG = ["region", "username", "password", "access_token"]
HASH_LENGTH = {"md5": 32, "sha1": 40, "sha256": 64}


class ESETError(Exception):
    """Only raise with a safe message suitable for MISP."""


class _NoMatch(Exception):
    """The requested ESET resource did not exist."""


def _poll(url, reply, deadline, headers, params):
    """Retry the same cached query, keeping its ID local to this page."""
    pending_id = None
    for attempt in range(13):
        pending_id = reply.headers.get("response-id", pending_id)
        if not isinstance(pending_id, str) or not re.fullmatch(r"[a-zA-Z0-9-]{1,128}", pending_id):
            raise ESETError("Invalid pending ESET response ID.")
        delay = min(2**attempt, 10)
        remaining = deadline - time.monotonic() - delay
        if remaining <= 0:
            break
        time.sleep(delay)
        reply = requests.request(
            "GET",
            url,
            headers={**headers, "response-id": pending_id},
            params=params,
            timeout=(5, min(35, remaining)),
            allow_redirects=False,
        )
        if reply.status_code != 202:
            return reply
    raise ESETError("ESET Connect query is still pending. Try again later.")


def _request(method, url, *, detail=False, **kwargs):
    # ESET can send 202 after 30 seconds and allows 120 seconds for processing.
    # https://help.eset.com/eset_connect/en-US/how_api_works.html
    try:
        deadline = time.monotonic() + 125
        reply = requests.request(method, url, timeout=(5, 35), allow_redirects=False, **kwargs)
        if detail and reply.status_code == 404:
            raise _NoMatch
        if method == "GET" and reply.status_code == 202:
            reply = _poll(url, reply, deadline, **kwargs)
        if reply.status_code != 200:
            raise ESETError(f"ESET Connect returned HTTP {reply.status_code}.")
        data = reply.json()
    except (requests.RequestException, ValueError):
        raise ESETError("ESET Connect request failed or returned invalid JSON.") from None
    if not isinstance(data, dict) or data.get("error"):
        raise ESETError("Invalid ESET Connect response.")
    return data


class Client:
    def __init__(self, config, service):
        region = (config.get("region") or "").strip().lower()
        if region not in ("eu", "de", "us", "ca", "jpn"):
            raise ESETError("Configure an ESET Connect region (eu, de, us, ca or jpn).")
        if service == "quarantine-management" and region == "jpn":
            raise ESETError("ESET Quarantine Management is unavailable in Japan.")
        self.origin = f"https://{region}.{service}.eset.systems"
        token = config.get("access_token")
        if not token:
            if not all(isinstance(config.get(k), str) and config[k].strip() for k in ("username", "password")):
                raise ESETError("Configure ESET API username and password or an access_token.")
            token = _request(
                "POST",
                f"https://{region}.business-account.iam.eset.systems/oauth/token",
                data={"grant_type": "password", "username": config["username"], "password": config["password"]},
            ).get("access_token")
        if not isinstance(token, str) or not token.strip():
            raise ESETError("ESET Connect authentication failed.")
        self.headers = {"Authorization": f"Bearer {token.strip()}"}

    def get(self, path, *, detail=False, **params):
        return _request("GET", self.origin + path, detail=detail, headers=self.headers, params=params)

    def detail(self, path, key, identifier, **params):
        row = self.get(f"{path}/{identifier}", detail=True, **params)[key]
        if str(UUID(row["uuid"])) != identifier:
            raise ESETError("Unexpected ESET Connect resource.")
        return row

    def pages(self, path, key, **params):
        params["pageSize"] = 100
        seen = set()
        for _ in range(10):
            page = self.get(path, **params)
            # Protobuf JSON may omit an empty repeated field.
            if key not in page and page.keys() - {"nextPageToken"}:
                raise ESETError("Unexpected ESET Connect collection.")
            rows = page.get(key, [])
            if not isinstance(rows, list) or len(rows) > params["pageSize"]:
                raise ESETError("Invalid ESET Connect page.")
            yield from rows
            token = page.get("nextPageToken")
            if token is None or token == "":
                return
            if not isinstance(token, str) or not token.strip() or len(token) > 4096 or token in seen:
                raise ESETError("Invalid ESET Connect page token.")
            seen.add(token)
            params["pageToken"] = token
        raise ESETError("ESET Connect lookup exceeded ten pages. No partial results returned.")


def normalize(kind, value):
    if not isinstance(value, str) or not value.strip() or len(value) > 1024:
        raise ValueError
    value = value.strip()
    if kind == "uuid":
        return str(UUID(value))
    if kind in ("ip-src", "ip-dst"):
        return str(ip_address(value))
    if kind in HASH_LENGTH:
        if len(value) != HASH_LENGTH[kind] or not re.fullmatch("[0-9a-fA-F]+", value):
            raise ValueError
        return value.lower()
    return value


def window(row, first=None, last=None):
    """Use event time as a point only when neither explicit bound exists."""
    for start, end in (("first_seen", "last_seen"), ("firstSeen", "lastSeen"), ("firstSeenTime", "lastSeenTime")):
        if start in row or end in row:
            return row.get(start), row.get(end)
    return first, last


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
        if relation in HASH_LENGTH:
            value = normalize(relation, value)
        attr = obj.add_attribute(relation, value=str(value), to_ids=False)
        set_observation_window(attr, *times)
    if not obj.attributes:
        raise ValueError
    return obj


def observable_url(value):
    """Exclude embedded credentials and non-URL strings."""
    if not value:
        return False
    try:
        parts = urlsplit(value)
        return bool(parts.scheme and parts.hostname and parts.username is None)
    except ValueError:
        return False


def file_object(row, times, comment=None):
    """File descriptor shared by Cloud Office Protection and Incident Management."""
    fields = [
        ("fullpath", row.get("path")),
        ("sha1", row.get("hashSha1")),
        ("sha256", row.get("hashSha2256")),
        ("size-in-bytes", row.get("sizeBytes")),
    ]
    if any(v is not None and v != "" for _, v in fields):
        return make_object("file", fields, window(row, *times), comment)


def expand(q, kinds, service, lookup):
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
        client = Client(request.get("config") or {}, service)
        try:
            for obj in lookup(client, kind, value):
                obj.add_reference(original.uuid, "related-to")
                event.add_object(obj)
        except _NoMatch:
            pass
        if not event.objects:
            note = make_object("annotation", [("text", "No matching ESET Connect records.")], window(source))
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except ESETError as exc:
        return {"error": str(exc)}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError, OverflowError):
        return {"error": "Invalid ESET Connect lookup or response."}
