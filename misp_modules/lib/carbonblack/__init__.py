"""Read-only Carbon Black Cloud and on-premises EDR expansion helpers."""

import json
import os
import re
import time
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window


class CarbonBlackError(Exception):
    """Only raise with messages safe to display in MISP."""


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise ValueError
    return value


def number(value):
    if not re.fullmatch("[1-9][0-9]{0,19}", str(value)):
        raise ValueError
    return str(value)


def normalize(kind, value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        raise ValueError
    if kind == "uuid":
        return str(UUID(value))
    if kind in ("md5", "sha256"):
        if len(value) != {"md5": 32, "sha256": 64}[kind] or not re.fullmatch("[0-9a-fA-F]+", value):
            raise ValueError
        return value.lower()
    if kind in ("ip-src", "ip-dst"):
        if "%" in value:
            raise ValueError
        return str(ip_address(value))
    if kind == "hostname":
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", value):
            raise ValueError
        # The on-premises sensor API uses case-sensitive hostname filters.
        return value
    return identifier(value)


def require_match(actual, expected):
    if actual != expected:
        raise CarbonBlackError("Carbon Black returned a different record.")


def records(rows, total, limit):
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError
    if total != len(rows) or len(rows) > limit:
        raise CarbonBlackError("Carbon Black result limit exceeded or response incomplete. Narrow the lookup.")
    return rows


class Client:
    def __init__(self, config):
        # The service operator selects the destination, never the MISP query.
        self.origin = os.environ.get(self.environment, "").strip().rstrip("/")
        parts = urlsplit(self.origin)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.port == 0
            or parts.path
            or parts.query
            or parts.fragment
            or "\\" in self.origin
        ):
            raise CarbonBlackError(f"Set {self.environment} to the HTTPS origin of the Carbon Black API.")
        for key in self.config:
            value = config.get(key)
            if not isinstance(value, str) or not re.fullmatch(r"[!-~]+", value):
                raise CarbonBlackError(f"Configure Carbon Black {key}.")
        self.headers = {"Accept": "application/json", "X-Auth-Token": self.token(config)}

    def request(self, path, *, params=None, body=None):
        response = requests.request(
            "GET" if body is None else "POST",
            self.origin + path,
            headers=self.headers,
            params=params,
            json=body,
            timeout=(4, 12),
            allow_redirects=False,
        )
        if response.status_code != 200:
            raise CarbonBlackError(f"Carbon Black returned HTTP {response.status_code}.")
        result = response.json()
        if isinstance(result, dict):
            if result.get("error") or result.get("error_code"):
                raise CarbonBlackError("Carbon Black returned an API error.")
        elif not isinstance(result, list):
            raise ValueError
        return result


class EDR(Client):
    environment = "MISP_CARBONBLACK_EDR_URL"
    config = {"api_token": "Required API token from the on-premises Carbon Black EDR user profile."}

    def token(self, config):
        return config["api_token"]


class Cloud(Client):
    environment = "MISP_CARBONBLACK_CLOUD_URL"
    config = {
        "org_key": "Required organization key from the Carbon Black Cloud API Access page.",
        "api_id": "Required API ID of a custom API key from the Carbon Black Cloud API Access page.",
        "api_secret": "Required API secret issued with the Carbon Black Cloud API ID.",
    }

    def __init__(self, config):
        super().__init__(config)
        self.org = identifier(config["org_key"])

    def request(self, path, *, body=None):
        data = super().request(path, body=body)
        require_match(data.get("org_key", self.org), self.org)
        return data

    def token(self, config):
        return config["api_secret"] + "/" + config["api_id"]

    def details(self, resource, body):
        path = f"/api/investigate/v2/orgs/{self.org}/{resource}/detail_jobs"
        job = self.request(path, body=body)
        if "job_id" not in job and job.get("num_found") == 0 and job.get("results") == []:
            return []
        job_id = str(UUID(job["job_id"]))
        for attempt in range(6):
            if attempt:
                time.sleep(1)
            result = self.request(f"{path}/{job_id}/results")
            contacted, completed = result["contacted"], result["completed"]
            if type(contacted) is not int or type(completed) is not int or not 0 <= completed <= contacted:
                raise ValueError
            if contacted == completed and (contacted or result.get("message") == "No data available"):
                rows = records(result["results"], result["num_found"], 1)
                for row in rows:
                    require_match(row.get("org_id", self.org), self.org)
                return rows
        raise CarbonBlackError("Carbon Black Cloud detail job still running. No partial results returned.")


def make_object(template, fields, times):
    obj = MISPObject(template, strict=True)
    set_observation_window(obj, *times)
    for relation, value in fields:
        if value is None or value == "":
            continue
        if type(value) not in (str, int, float) or len(str(value)) > 4096:
            raise ValueError
        attr = obj.add_attribute(relation, value=str(value), to_ids=False)
        set_observation_window(attr, *times)
    if not obj.attributes:
        raise ValueError
    return obj


def basename(path):
    if path:
        return path.replace("\\", "/").rsplit("/", 1)[-1]


def expand(q, kinds, client_class, lookup):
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
        client = client_class(request.get("config") or {})
        for obj in lookup(client, kind, value):
            obj.add_reference(original.uuid, "related-to")
            event.add_object(obj)
        if not event.objects:
            note = make_object("annotation", [("text", "No matching Carbon Black records.")], (None, None))
            note.add_reference(original.uuid, "describes")
            event.add_object(note)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except CarbonBlackError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "Carbon Black request failed or returned invalid JSON."}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError, OverflowError):
        return {"error": "Invalid Carbon Black lookup or response."}
