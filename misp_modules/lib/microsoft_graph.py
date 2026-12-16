"""Microsoft Graph Security v1.0 requests and MISP expansion helpers."""

import json
import re
from ipaddress import ip_address
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

CONFIG = ["token", "tenant_id", "client_id", "client_secret"]
ROOT = "https://graph.microsoft.com/v1.0/security/"
DOCS = "https://learn.microsoft.com/en-us/graph/api/"


class GraphError(ValueError):
    pass


def hostname(value):
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")
    ):
        raise GraphError("A valid DNS name is required.")
    return name


def request(method, endpoint, **options):
    response = requests.request(method, endpoint, timeout=(5, 20), allow_redirects=False, **options)
    if response.status_code == 429:
        raise GraphError("Microsoft Graph rate limit reached. Retry later.")
    if response.status_code != 200:
        raise GraphError(
            f"Microsoft returned HTTP {response.status_code}. Check token permissions and endpoint entitlement."
        )
    data = response.json()
    if not isinstance(data, dict) or "error" in data:
        raise GraphError("Microsoft returned an invalid response.")
    return data


def access_token(config):
    if token := config.get("token"):
        if isinstance(token, str) and re.fullmatch(r"[!-~]{1,16384}", token):
            return token
        raise GraphError("The token must be a nonempty string without whitespace.")
    tenant, client, secret = (config.get(key) for key in ("tenant_id", "client_id", "client_secret"))
    if not all(isinstance(value, str) and value for value in (tenant, client, secret)):
        raise GraphError("Configure a Graph token or tenant ID, client ID and client secret.")
    tenant = str(UUID(tenant))
    client = str(UUID(client))
    result = request(
        "POST",
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data={
            "client_id": client,
            "client_secret": secret,
            "grant_type": "client_credentials",
            "scope": "https://graph.microsoft.com/.default",
        },
    )
    token = result.get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,16384}", token):
        raise GraphError("Microsoft did not return a usable Graph access token.")
    return token


def text(value):
    return value.strip() if isinstance(value, str) else ""


def child(row, key):
    return row[key] if isinstance(row.get(key), dict) else {}


def records(value):
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise GraphError("Microsoft Graph returned an invalid collection.")
    return value


def address(value):
    try:
        ip = ip_address(text(value))
        if not getattr(ip, "scope_id", None):
            return str(ip)
    except ValueError:
        pass
    return None


def identifier(value):
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.~-]{0,511}", value):
        raise GraphError("Provide one Microsoft Graph resource ID.")
    return value


class Client:
    def __init__(self, config):
        self.config = config
        self.token = None

    def get(self, path, **params):
        if self.token is None:
            self.token = access_token(self.config)
        return request(
            "GET",
            ROOT + path,
            headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json"},
            params=params or None,
        )

    def entity(self, collection, value, **params):
        row = self.get(f"{collection}/{identifier(value)}", **params)
        if row.get("id") != value:
            raise GraphError("Microsoft Graph returned a different or missing resource ID.")
        return row


def date(value):
    # Graph returns fractional seconds with up to seven digits. Python 3.10 accepts three or six.
    if isinstance(value, str):
        value = re.sub(r"(?<=:\d\d)\.(\d+)", lambda m: "." + m[1][:6].ljust(6, "0"), value)
    return observation_datetime(value)


def make_object(template, row, fields, label, *, first=None, last=None):
    """Apply only the current resource's observation window, including partial bounds."""
    obj = MISPObject(template, strict=True)
    obj.comment = f"Microsoft Graph {label}"
    if resource_id := text(row.get("id")):
        obj.comment += f" ({resource_id})"
    first = date(row.get("firstSeenDateTime")) or date(first)
    last = date(row.get("lastSeenDateTime")) or date(last)
    set_observation_window(obj, first, last)
    for relation, value in fields:
        if type(value) is int:
            value = str(value)
        if not text(value):
            continue
        attr = obj.add_attribute(relation, value=value.strip(), to_ids=False)
        set_observation_window(attr, first, last)
    if not obj.attributes:
        raise GraphError("Microsoft Graph returned an empty record.")
    return obj


def expand(q, kinds, lookup):
    if q is False:
        return False
    try:
        payload = json.loads(q)
        source = payload["attribute"]
        kind, value = source["type"], text(source["value"])
        if kind not in kinds or not value or len(value) > 512 or not isinstance(source["uuid"], str):
            raise ValueError
        UUID(source["uuid"])
        config = payload.get("config") or {}
        if not isinstance(config, dict):
            raise ValueError
        event = MISPEvent()
        original = event.add_attribute(**source)
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Provide a supported attribute with a UUID, a nonempty value and valid Graph configuration."}

    try:
        for obj in lookup(Client(config), kind, value, original.uuid):
            event.add_object(obj)
        if not event.objects:
            raise GraphError("No matching Microsoft Graph records found.")
        result = json.loads(event.to_json())
        return {"results": {key: result[key] for key in ("Attribute", "Object")}}
    except GraphError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Microsoft Graph request failed or returned invalid JSON."}
    except (AttributeError, KeyError, ValueError, TypeError, PyMISPError):
        return {"error": "Invalid Microsoft Graph configuration or response."}
