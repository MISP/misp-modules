"""Read-only Bitdefender GravityZone JSON-RPC client and MISP helpers."""

import json
import os
import re
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

CONFIG = ["apikey", "service_key"]
PAGE_SIZE = 100
MAX_PAGES = 10


class GravityZoneError(Exception):
    """Only raise with a safe message suitable for MISP."""


class Client:
    def __init__(self, config):
        # The administrator controls where credentials can be sent.
        self.base = os.environ.get("MISP_GRAVITYZONE_URL", "").strip().rstrip("/")
        parts = urlsplit(self.base)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.port == 0
            or parts.query
            or parts.fragment
            or "\\" in self.base
        ):
            raise GravityZoneError("Set MISP_GRAVITYZONE_URL to the HTTPS Control Center API Access URL.")
        personal, service = config.get("apikey"), config.get("service_key")
        key = personal or service
        if bool(personal) == bool(service) or not isinstance(key, str) or not re.fullmatch(r"[!-~]+", key):
            raise GravityZoneError("Configure exactly one GravityZone apikey or service_key.")
        self.auth = {"auth": (personal, "")} if personal else {"headers": {"X-API-Key": service}}

    def call(self, path, method, **params):
        request_id = str(uuid4())
        payload = {"id": request_id, "jsonrpc": "2.0", "method": method, "params": params}
        response = requests.post(
            f"{self.base}/{path}", json=payload, timeout=(5, 20), allow_redirects=False, **self.auth
        )
        if response.status_code != 200:
            raise GravityZoneError(f"GravityZone returned HTTP {response.status_code}.")
        reply = response.json()
        if not isinstance(reply, dict) or reply.get("id") != request_id or reply.get("jsonrpc") != "2.0":
            raise GravityZoneError("Invalid GravityZone JSON-RPC envelope.")
        # getEndpointsList includes "error": null on successful responses.
        if reply.get("error") is not None or not isinstance(reply.get("result"), dict):
            raise GravityZoneError("GravityZone could not complete the lookup. Check API permissions and input.")
        return reply["result"]

    def pages(self, path, method, **params):
        # getEndpointsList reports totals only on page one. getSimilarEmails
        # reports a total and an emails array, without page numbers.
        emails = method == "getSimilarEmails"
        seen = set()
        for page in range(1, MAX_PAGES + 1):
            data = self.call(path, method, page=page, perPage=PAGE_SIZE, **params)
            if emails and data.get("success") is not True:
                raise GravityZoneError("GravityZone email lookup failed.")
            if page == 1:
                total = data["total"]
                if type(total) is not int or total < 0:
                    raise ValueError
                if total > PAGE_SIZE * MAX_PAGES:
                    raise GravityZoneError("GravityZone returned over 1000 records. No partial results returned.")
            rows = data["emails" if emails else "items"]
            if not isinstance(rows, list) or len(rows) > PAGE_SIZE or data.get("total", total) != total:
                raise ValueError
            if not emails and data["page"] != page:
                raise ValueError
            for row in rows:
                identifier = row.get("id") or row.get("incidentId") or row.get("_id")
                if not isinstance(identifier, str) or not identifier or identifier in seen:
                    raise GravityZoneError("Invalid or repeated GravityZone record.")
                seen.add(identifier)
                yield row
            more = len(seen) < total
            if (
                len(seen) > total
                or (more and not rows)
                or data.get("hasMoreRecords", more) is not more
                or ("pagesCount" in data and (page < data["pagesCount"]) != more)
            ):
                raise GravityZoneError("Inconsistent GravityZone pagination. No partial results returned.")
            if not more:
                return
        raise GravityZoneError("GravityZone exceeded ten pages. No partial results returned.")


def identifier(value):
    if not re.fullmatch("[a-fA-F0-9]{24}", value):
        raise GravityZoneError("Expected a 24-character hexadecimal GravityZone ID.")
    return value.lower()


def normalize(kind, value):
    if not isinstance(value, str) or not value.strip() or len(value) > 4096 or re.search(r"[\x00-\x1f\x7f]", value):
        raise ValueError
    if kind in ("md5", "sha256"):
        if len(value) != {"md5": 32, "sha256": 64}[kind] or not re.fullmatch("[0-9a-fA-F]+", value):
            raise ValueError
        return value.lower()
    if kind in ("ip-src", "ip-dst"):
        if "%" in value:
            raise ValueError
        return str(ip_address(value))
    if kind == "mac-address":
        if not re.fullmatch(r"[0-9a-fA-F]{2}([:-]?)(?:[0-9a-fA-F]{2}\1){4}[0-9a-fA-F]{2}", value):
            raise ValueError
        return ":".join(re.findall("..", value.replace("-", "").replace(":", "").lower()))
    return value


def window(row, first=None, last=None):
    for start, end in (("firstSeen", "lastSeen"), ("first_seen", "last_seen")):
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
        if type(value) not in (int, str) or len(str(value)) > 16384:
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
        if not event.objects:
            note = make_object("annotation", [("text", "No matching GravityZone records.")])
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except GravityZoneError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "GravityZone request failed or returned invalid JSON."}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError, OverflowError):
        return {"error": "Invalid GravityZone lookup or response."}
