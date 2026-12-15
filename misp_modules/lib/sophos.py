"""Read-only Sophos tenant API access and MISP result handling."""

import json
import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

GLOBAL = "https://api.central.sophos.com"
GRAPHQL = "https://api.taegis.sophos.com/graphql"
TOKEN = "https://id.sophos.com/api/v2/oauth2/token"
CONFIG = ["client_id", "client_secret"]


class SophosError(Exception):
    """Only raise with a safe message suitable for returning to MISP."""


def _request(method, url, **kwargs):
    try:
        response = requests.request(method, url, timeout=(5, 15), allow_redirects=False, **kwargs)
        if response.status_code != 200:
            raise SophosError(f"Sophos returned HTTP {response.status_code}.")
        data = response.json()
    except requests.RequestException:
        raise SophosError("Sophos request failed or returned invalid JSON.") from None
    if not isinstance(data, dict):
        raise SophosError("Invalid Sophos response.")
    return data


class Tenant:
    def __init__(self, config):
        if not isinstance(config, dict) or not all(
            isinstance(config.get(k), str) and config[k].strip() for k in CONFIG
        ):
            raise SophosError("Configure Sophos tenant client_id and client_secret.")
        credentials = {k: config[k] for k in CONFIG}
        token = _request("POST", TOKEN, data=dict(credentials, grant_type="client_credentials", scope="token"))
        access = token.get("access_token")
        if not isinstance(access, str) or not access.strip():
            raise SophosError("Sophos authentication failed.")
        auth = {"Authorization": f"Bearer {access}"}
        who = _request("GET", GLOBAL + "/whoami/v1", headers=auth)
        if who.get("idType") != "tenant":
            raise SophosError("Use a Sophos tenant service principal.")
        self.headers = {**auth, "X-Tenant-ID": str(UUID(who["id"]))}
        self.region = who["apiHosts"]["dataRegion"]
        if not re.fullmatch(r"https://api-[a-z]{2}[0-9]{2}\.central\.sophos\.com", self.region):
            raise SophosError("Unexpected Sophos regional API host.")

    def get(self, path, **params):
        host = GLOBAL if path.startswith("/audit/") else self.region
        return _request("GET", host + path, headers=self.headers, params=params)

    def pages(self, path, *, search=False, **params):
        """Read a bounded number of pages from endpoints using pageFromKey."""
        params["pageSize"] = 25
        for _ in range(3):
            if search:
                page = _request("POST", self.region + path, headers=self.headers, json=params.copy())
            else:
                page = self.get(path, **params)
            items = records(page["items"])
            if len(items) > params["pageSize"]:
                raise SophosError("Unexpected Sophos page size.")
            yield from items
            cursor = page["pages"].get("nextKey")
            if not cursor:
                return
            if not isinstance(cursor, str):
                raise ValueError
            params["pageFromKey"] = cursor
        raise SophosError("Sophos lookup exceeded 75 records. No partial results returned.")

    def graphql(self, query, **variables):
        result = _request("POST", GRAPHQL, headers=self.headers, json={"query": query, "variables": variables})
        if result.get("errors") or not isinstance(result.get("data"), dict):
            raise SophosError("Sophos GraphQL query failed.")
        return result["data"]


def utc_days_ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def records(items):
    if not isinstance(items, list) or not all(isinstance(row, dict) for row in items):
        raise SophosError("Invalid Sophos result list.")
    return items


def make_object(template, fields, first=None, last=None, comment=None):
    """Use template relations and the same provider window on the object and its attributes."""
    obj = MISPObject(template, strict=True)
    if comment:
        obj.comment = comment
    set_observation_window(obj, first, last)
    for relation, value in fields:
        if value is None or value == "":
            continue
        if not isinstance(value, (str, int, float)) or len(str(value)) > 16384:
            raise ValueError
        attr = obj.add_attribute(relation, value=str(value), to_ids=False)
        set_observation_window(attr, first, last)
    if not obj.attributes:
        raise ValueError
    return obj


def results(event):
    data = json.loads(event.to_json())
    return {"results": {k: data[k] for k in ("Attribute", "Object") if data.get(k)}}


def expand(q, kinds, lookup):
    if q is False:
        return False
    try:
        request = json.loads(q)
        source = request["attribute"]
        kind, value = source["type"], source["value"]
        if not isinstance(source["uuid"], str) or not isinstance(kind, str):
            raise ValueError
        UUID(source["uuid"])
        if kind not in kinds or not isinstance(value, str) or not value.strip() or len(value) > 1024:
            raise ValueError
        value = value.strip()
        if kind == "uuid":
            value = str(UUID(value))
        if kind == "mac-address" and not re.fullmatch(r"(?:[a-fA-F0-9]{2}[:-]){5}[a-fA-F0-9]{2}", value):
            raise ValueError
        if kind in ("ip-src", "ip-dst"):
            value = str(ip_address(value))
        event = MISPEvent()
        original = event.add_attribute(**source)
        tenant = Tenant(request.get("config"))
        for obj in lookup(tenant, kind, value):
            obj.add_reference(original.uuid, "related-to")
            event.add_object(obj)
        if not event.objects:
            note = make_object(
                "annotation",
                [("text", "No matching Sophos records for this lookup.")],
                source.get("first_seen"),
                source.get("last_seen"),
            )
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        return results(event)
    except SophosError as exc:
        return {"error": str(exc)}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Sophos lookup or response."}
