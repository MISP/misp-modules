"""Read-only lookups against the Kaspersky Security Center 15.1 Open API."""

import json
import ntpath
import os
import re
from base64 import b64decode, b64encode
from contextlib import contextmanager
from ipaddress import IPv4Address
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

CONFIG = ["token", "username", "password"]
LIMIT = 100
HASH_FIELDS = {"md5": "FILE_HASH_MD5", "sha256": "FILE_HASH_SHA256"}
HEX_LENGTH = {"md5": 32, "sha256": 64, "x509-fingerprint-sha1": 40, "x509-fingerprint-sha256": 64}


class KSCError(Exception):
    """Only raise with a safe message suitable for MISP."""


def _authorization(config):
    if not isinstance(config, dict):
        raise KSCError("Configure KSC authentication.")
    token = config.get("token")
    if token:
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
            raise KSCError("Invalid KSC token.")
        return "KSCT " + token
    user, password = config.get("username"), config.get("password")
    if not all(isinstance(s, str) and s for s in (user, password)):
        raise KSCError("Configure a KSC token or internal username and password.")
    user, password = (b64encode(s.encode()).decode("ascii") for s in (user, password))
    return f'KSCBasic user="{user}", pass="{password}", internal="1"'


def _origin():
    # Keep the destination of server-side credentials outside request configuration.
    url = os.environ.get("MISP_KSC_URL", "").strip().rstrip("/")
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.path
        or parts.query
        or parts.fragment
        or parts.port == 0
    ):
        raise KSCError("Set MISP_KSC_URL to the HTTPS origin of the KSC Administration Server.")
    return url + "/api/v1.0/"


def _identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[!-~]{1,2048}", value):
        raise KSCError("Invalid KSC session or result identifier.")
    return value


def _decode(value):
    """Unwrap typed KLOAPI values inside a params container."""
    if not isinstance(value, dict):
        return value
    kind, raw = value["type"], value["value"]
    if kind == "binary":
        return b64decode(raw, validate=True).hex()
    if kind == "long" and type(raw) is int:
        return raw
    if kind in ("datetime", "date") and isinstance(raw, str):
        return raw
    raise KSCError("Unexpected KSC field type.")


def _records(container, count):
    rows = container["KLCSP_ITERATOR_ARRAY"]
    if not isinstance(rows, list) or len(rows) != count:
        raise KSCError("Incomplete KSC result set.")
    result = []
    for item in rows:
        if item["type"] != "params":
            raise KSCError("Invalid KSC record.")
        result.append({k: _decode(v) for k, v in item["value"].items()})
    return result


def _count(value):
    if type(value) is not int or value < 0:
        raise KSCError("Invalid KSC result count.")
    if value > LIMIT:
        raise KSCError(f"More than {LIMIT} KSC matches. No partial results returned.")
    return value


class Client:
    def __init__(self, http):
        self.http = http
        self.base = _origin()
        self.headers = {}

    def call(self, method, **params):
        try:
            response = self.http.post(
                self.base + method, json=params, headers=self.headers, timeout=(5, 15), allow_redirects=False
            )
            if response.status_code != 200:
                raise KSCError(f"KSC returned HTTP {response.status_code}.")
            data = response.json()
        except requests.RequestException:
            raise KSCError("KSC request failed or returned invalid JSON.") from None
        if not isinstance(data, dict) or "PxgError" in data:
            raise KSCError("KSC could not complete the request.")
        return data

    @contextmanager
    def session(self, config):
        self.headers = {"Authorization": _authorization(config)}
        session = self.call("Session.StartSession")["PxgRetVal"]
        self.headers = {"X-KSC-Session": _identifier(session)}
        try:
            yield self
        finally:
            self.call("Session.EndSession")

    def view(self, name, condition, fields):
        result = self.call(
            "SrvView.ResetIterator",
            wstrViewName=name,
            wstrFilter=condition,
            vecFieldsToReturn=fields,
            vecFieldsToOrder=[],
            pParams={"TOP_N": LIMIT + 1},
            lifetimeSec=60,
        )
        iterator = _identifier(result["wstrIteratorId"])
        try:
            count = _count(self.call("SrvView.GetRecordCount", wstrIteratorId=iterator)["PxgRetVal"])
            if not count:
                return []
            # Both positions are zero-based and inclusive.
            page = self.call("SrvView.GetRecordRange", wstrIteratorId=iterator, nStart=0, nEnd=count - 1)
            return _records(page["pRecords"], count)
        finally:
            self.call("SrvView.ReleaseIterator", wstrIteratorId=iterator)

    def host_group(self, method, **params):
        result = self.call("HostGroup." + method, lMaxLifeTime=60, **params)
        accessor = _identifier(result["strAccessor"])
        try:
            count = _count(result["PxgRetVal"])
            rows = []
            while len(rows) < count:
                remaining = count - len(rows)
                page = self.call(
                    "ChunkAccessor.GetItemsChunk", strAccessor=accessor, nStart=len(rows), nCount=remaining
                )
                size = _count(page["PxgRetVal"])
                if not 0 < size <= remaining:
                    raise KSCError("Invalid KSC chunk size.")
                rows.extend(_records(page["pChunk"], size))
            return rows
        finally:
            self.call("ChunkAccessor.Release", strAccessor=accessor)


def _normalize(kind, value):
    if not isinstance(value, str) or not value.strip() or len(value) > 1024:
        raise ValueError
    value = value.strip()
    if kind in HEX_LENGTH:
        if not re.fullmatch("[0-9a-fA-F]+", value) or len(value) != HEX_LENGTH[kind]:
            raise ValueError
        return value.lower()
    if kind == "counter":
        if not re.fullmatch("[0-9]{1,19}", value) or int(value) >= 2**63:
            raise ValueError
        return str(int(value))
    if kind in ("ip-src", "ip-dst"):
        return str(IPv4Address(value))
    if not value.isprintable() or any(c in value for c in "*?[]"):
        raise KSCError("Use an exact KSC lookup value without wildcards.")
    return value


def quoted(value):
    """KSC string filters escape literal quotes by doubling them."""
    return '"' + value.replace('"', '""') + '"'


def matching_files(client, view, kind, value, extra_fields):
    """Query an Application Control view and recheck the returned file identity."""
    # FILE_NONEMPTY_NAME can come from VersionInfo even after the file was renamed.
    instance = view == "ACHostExeFilesSrvViewName"
    name_field = "FILE_PATH" if instance else "FILE_NONEMPTY_NAME"
    if kind in HASH_FIELDS:
        condition = f"({HASH_FIELDS[kind]}=0x{value})"
    elif instance:
        if ntpath.basename(value) != value:
            raise KSCError("Use a filename without a directory path.")
        patterns = (value, "*\\" + value, "*/" + value)
        condition = "(|" + "".join(f"(FILE_PATH={quoted(pattern)})" for pattern in patterns) + ")"
    else:
        condition = f"(FILE_NONEMPTY_NAME={quoted(value)})"

    selection = [name_field, *HASH_FIELDS.values(), *extra_fields]
    for row in client.view(view, condition, selection):
        filename = row.get(name_field)
        if instance and filename:
            filename = ntpath.basename(filename)
        candidate = filename if kind == "filename" else row.get(HASH_FIELDS[kind])
        if not candidate or candidate.casefold() != value.casefold():
            continue
        fields = [("filename", filename)]
        fields.extend((name, _normalize(name, row[field])) for name, field in HASH_FIELDS.items() if row.get(field))
        yield row, fields


def make_object(template, fields, first=None, last=None, comment=None):
    obj = MISPObject(template, strict=True)
    if comment:
        obj.comment = comment
    set_observation_window(obj, first, last)
    for relation, value in fields:
        if value is None or value == "":
            continue
        if type(value) not in (str, int) or len(str(value)) > 16384:
            raise ValueError
        attr = obj.add_attribute(relation, value=str(value), to_ids=False)
        set_observation_window(attr, first, last)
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
        value = _normalize(kind, source["value"])
        event = MISPEvent()
        original = event.add_attribute(**source)
        with requests.Session() as http, Client(http).session(request.get("config")) as client:
            for obj in lookup(client, kind, value):
                obj.add_reference(original.uuid, "related-to")
                event.add_object(obj)
        if not event.objects:
            note = make_object(
                "annotation", [("text", "No matching KSC records.")], source.get("first_seen"), source.get("last_seen")
            )
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except KSCError as exc:
        return {"error": str(exc)}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError, OverflowError):
        return {"error": "Invalid KSC lookup or response."}
