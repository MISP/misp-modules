"""Read-only lookups in the WithSecure Elements production API."""

import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

CONFIG = ["client_id", "client_secret", "organization_id"]
ORIGIN = "https://api.connect.withsecure.com"
MAX_RECORDS = 100
MAX_PAGES = 10


class ElementsError(Exception):
    """A message safe to display to the analyst."""


def identifier(value):
    if not isinstance(value, str) or str(UUID(value)) != value.lower():
        raise ValueError
    return value.lower()


class Client:
    def __init__(self, http, config):
        if not isinstance(config, dict) or not all(
            isinstance(config.get(key), str) and config[key].strip() for key in ("client_id", "client_secret")
        ):
            raise ElementsError("Configure WithSecure client_id and client_secret.")
        self.auth = (config["client_id"], config["client_secret"])
        self.scope = {}
        if config.get("organization_id"):
            self.scope["organizationId"] = identifier(config["organization_id"])
        self.http = http
        self.http.headers.update({"User-Agent": "MISP-Modules/WithSecure", "Accept": "application/json"})

    def _request(self, method, path, **kwargs):
        try:
            response = self.http.request(method, ORIGIN + path, timeout=15, allow_redirects=False, **kwargs)
            if response.status_code != 200:
                raise ElementsError(f"WithSecure request failed (HTTP {response.status_code}).")
            result = response.json()
        except (requests.RequestException, ValueError):
            raise ElementsError("WithSecure request failed or returned invalid JSON.") from None
        if not isinstance(result, dict):
            raise ElementsError("Unexpected WithSecure response.")
        return result

    def query(self, path, *, form=False, **filters):
        # Authenticate only after the module has validated the lookup value.
        if "Authorization" not in self.http.headers:
            token = self._request(
                "POST",
                "/as/token.oauth2",
                auth=self.auth,
                data={"grant_type": "client_credentials", "scope": "connect.api.read"},
            ).get("access_token")
            if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
                raise ElementsError("Invalid WithSecure access token.")
            self.http.headers["Authorization"] = f"Bearer {token}"
        params = {**self.scope, **filters}
        if form:
            return self._request("POST", path, data=params)
        return self._request("GET", path, params=params)

    def items(self, path, **filters):
        anchors = set()
        count = 0
        for _ in range(MAX_PAGES):
            page = self.query(path, **filters)
            rows = page["items"]
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise ElementsError("Invalid WithSecure result page.")
            count += len(rows)
            if count > MAX_RECORDS:
                raise ElementsError(f"More than {MAX_RECORDS} WithSecure records. No partial results returned.")
            yield from rows
            anchor = page.get("nextAnchor")
            if anchor is None:
                return
            if not isinstance(anchor, str) or not anchor or anchor in anchors:
                raise ElementsError("Invalid WithSecure pagination anchor.")
            anchors.add(anchor)
            filters["anchor"] = anchor
        raise ElementsError("Too many WithSecure pages. No partial results returned.")


def make_object(template, fields, first=None, last=None, comment=None):
    obj = MISPObject(template, strict=True)
    if comment:
        obj.comment = comment
    set_observation_window(obj, first, last)
    for relation, value in fields:
        if value is None or value == "":
            continue
        if type(value) not in (str, int, float) or len(str(value)) > 16384:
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
        kind, value = source["type"], source["value"]
        identifier(source["uuid"])
        if kind not in kinds or not isinstance(value, str) or not value.strip() or not value.isprintable():
            raise ValueError
        event = MISPEvent()
        original = event.add_attribute(**source)
        with requests.Session() as http:
            client = Client(http, request.get("config"))
            for obj in lookup(client, kind, value.strip()):
                obj.add_reference(original.uuid, "related-to")
                event.add_object(obj)
        if not event.objects:
            note = make_object("annotation", [("text", "No matching WithSecure records.")])
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except ElementsError as exc:
        return {"error": str(exc)}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError, OverflowError):
        return {"error": "Invalid WithSecure lookup, configuration or response."}
