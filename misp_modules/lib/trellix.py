"""Read-only Trellix API v2 client and MISP expansion helpers."""

import json
import re
from ipaddress import ip_address
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

API = "https://api.manage.trellix.com"
TOKEN = "https://iam.cloud.trellix.com/iam/v1.0/token"
CONFIG = ["client_id", "client_secret", "api_key"]
INSIGHTS = "ins.user"
HASH_LENGTH = {"md5": 32, "imphash": 32, "sha1": 40, "sha256": 64}


class TrellixError(Exception):
    """Only raise with a safe message suitable for MISP."""


def _request(method, url, **kwargs):
    try:
        reply = requests.request(method, url, timeout=(5, 15), allow_redirects=False, **kwargs)
        if reply.status_code != 200:
            raise TrellixError(f"Trellix returned HTTP {reply.status_code}.")
        data = reply.json()
    except requests.RequestException:
        raise TrellixError("Trellix request failed or returned invalid JSON.") from None
    if not isinstance(data, dict) or data.get("errors"):
        raise TrellixError("Invalid Trellix response.")
    return data


def jsonapi_page(page):
    """Return records and just the opaque offset from a JSON:API next link."""
    link = (page.get("links") or page.get("Links") or {}).get("next")
    if not link:
        return page["data"], None
    offsets = parse_qs(urlsplit(link).query).get("page[offset]", [])
    if len(offsets) != 1:
        raise TrellixError("Invalid Trellix page offset.")
    return page["data"], offsets[0]


class Client:
    def __init__(self, config, scope):
        if not isinstance(config, dict) or not all(
            isinstance(config.get(key), str) and config[key].strip() for key in CONFIG
        ):
            raise TrellixError("Configure Trellix client_id, client_secret and api_key.")
        if scope == INSIGHTS:
            scope = config.get("insights_scope") or INSIGHTS
            if scope not in ("ins.user", "ins.suser", "ins.ms.r"):
                raise TrellixError("Invalid Trellix Insights scope.")
        token = _request(
            "POST",
            TOKEN,
            auth=(config["client_id"], config["client_secret"]),
            data={"grant_type": "client_credentials", "scope": scope},
        ).get("access_token")
        if not isinstance(token, str) or not token.strip():
            raise TrellixError("Trellix authentication failed.")
        self.headers = {"Authorization": f"Bearer {token}", "x-api-key": config["api_key"]}

    def get(self, path, **params):
        headers = self.headers.copy()
        if path.startswith("/edr/"):
            # EDR requires the JSON:API media type even for bodyless GETs.
            headers["Content-Type"] = "application/vnd.api+json"
        return _request("GET", API + path, headers=headers, params=params)

    def detail(self, path, identifier, **params):
        reply = self.get(f"{path}/{identifier}", **params)
        # XDR cases use a bare resource, other APIs wrap it in data.
        row = reply.get("data", reply)
        if str(row["id"]).lower() != identifier.lower() or not isinstance(row["attributes"], dict):
            raise TrellixError("Unexpected Trellix resource.")
        return row["attributes"]

    def pages(self, path, *, unpack=jsonapi_page, **params):
        """Keep the original URL and filters across supported pagination formats."""
        params["page[limit]"] = 25
        seen = set()
        for _ in range(4):
            rows, offset = unpack(self.get(path, **params))
            if not isinstance(rows, list) or len(rows) > 25:
                raise TrellixError("Invalid Trellix page.")
            yield from rows
            if offset is None:
                return
            if not isinstance(offset, str) or not offset.strip() or len(offset) > 2048 or offset in seen:
                raise TrellixError("Invalid Trellix page offset.")
            seen.add(offset)
            params["page[offset]"] = offset
        raise TrellixError("Trellix lookup exceeded four pages. No partial results returned.")


def normalize(kind, value):
    if not isinstance(value, str) or not value.strip() or len(value) > 1024:
        raise ValueError
    value = value.strip()
    if kind in HASH_LENGTH:
        if len(value) != HASH_LENGTH[kind] or not re.fullmatch("[0-9a-fA-F]+", value):
            raise ValueError
        return value.lower()
    if kind == "uuid":
        return str(UUID(value))
    if kind == "counter":
        if not re.fullmatch("[0-9]{1,19}", value):
            raise ValueError
        return str(int(value))
    if kind in ("ip-src", "ip-dst"):
        return str(ip_address(value))
    return value


def _time(value):
    # Trellix feeds can use epoch milliseconds as well as seconds and ISO dates.
    if isinstance(value, str) and re.fullmatch(r"[0-9]{12,13}(?:\.[0-9]+)?", value):
        value = float(value)
    if type(value) in (float, int) and 1e11 <= value < 1e13:
        return value / 1000
    return value


def window(row, first=None, last=None):
    """Preserve independent bounds, preferring explicit sightings to event times."""

    def bound(prefix, fallback):
        for suffix in ("-seen", "Seen", "_seen", "seen"):
            value = row.get(prefix + suffix)
            if value is not None:
                return _time(value)
        return _time(fallback)

    return bound("first", first), bound("last", last)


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


def expand(q, kinds, scope, lookup):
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
        client = Client(request.get("config"), scope)
        for obj in lookup(client, kind, value):
            obj.add_reference(original.uuid, "related-to")
            event.add_object(obj)
        if not event.objects:
            note = make_object("annotation", [("text", "No matching Trellix records.")], window(source))
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except TrellixError as exc:
        return {"error": str(exc)}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError, OverflowError):
        return {"error": "Invalid Trellix lookup or response."}
