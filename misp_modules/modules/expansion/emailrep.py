import json
import re
from datetime import datetime, timezone
from urllib.parse import quote

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://emailrep.io"
mispattributes = {"input": ["email-src", "email-dst", "target-email"], "format": "misp_standard"}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "EmailRep Lookup",
    "description": "Retrieve provider reputation and observation history for an email address.",
    "module-type": ["expansion", "hover"],
    "logo": "",
    "requirements": ["requests", "pymisp"],
    "features": (
        "Retains EmailRep's reputation, explicit suspicion flag, reference count and details in a linked annotation. "
        "Provider first and last observation dates populate the native UTC fields when available. apikey is optional "
        "when the provider permits anonymous lookups."
    ),
    "references": ["https://github.com/sublime-security/emailrep.io", API_URL],
    "input": "An email-src, email-dst or target-email attribute.",
    "output": "A linked annotation with EmailRep context and source observation dates.",
}


class EmailRepError(ValueError):
    pass


def _address(value):
    if not isinstance(value, str):
        raise EmailRepError("An email address is required.")
    local, separator, domain = value.strip().rpartition("@")
    if not separator or not re.fullmatch(r"[^@\s\x00-\x1f\x7f]{1,64}", local):
        raise EmailRepError("A single email address is required.")
    domain = domain.encode("idna").decode("ascii").lower()
    if len(domain) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in domain.split(".")
    ):
        raise EmailRepError("The email address has an invalid DNS domain.")
    return f"{local}@{domain}"


def _lookup(address, config):
    headers = {"User-Agent": "MISP-Modules/EmailRep", "Accept": "application/json"}
    key = config.get("apikey")
    if key is not None:
        if not isinstance(key, str) or (key.strip() and not re.fullmatch(r"[!-~]+", key.strip())):
            raise EmailRepError("The EmailRep API key must be a string without embedded whitespace.")
        if key.strip():
            headers["Key"] = key.strip()
    response = requests.get(
        f"{API_URL}/{quote(address, safe='')}",
        headers=headers,
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code == 404:
        return None
    if response.status_code != 200:
        raise EmailRepError(f"EmailRep returned HTTP {response.status_code}.")
    data = response.json()
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("email"), str)
        or data["email"].casefold() != address.casefold()
        or not isinstance(data.get("details"), dict)
    ):
        raise EmailRepError("EmailRep returned an invalid response or a different email address.")
    return data


def _date(value):
    if not isinstance(value, str):
        return None
    if re.fullmatch(r"[0-9]{1,2}/[0-9]{1,2}/[0-9]{4}", value):
        try:
            return datetime.strptime(value, "%m/%d/%Y").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return observation_datetime(value) if re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}", value) else None


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if (
            not isinstance(attribute, dict)
            or not check_input_attribute(attribute)
            or attribute["type"] not in mispattributes["input"]
        ):
            raise EmailRepError("An email attribute with a UUID is required.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise EmailRepError("The config must be a JSON object.")
        address = _address(attribute["value"])
        event = MISPEvent()
        event.add_attribute(**attribute)
        if (data := _lookup(address, config)) is not None:
            obj = MISPObject("annotation")
            obj.comment = "EmailRep reputation and observed history"
            context = {k: data[k] for k in ("reputation", "suspicious", "references", "details") if k in data}
            obj.add_attribute("text", value=json.dumps(context, sort_keys=True), to_ids=False, disable_correlation=True)
            obj.add_attribute("ref", value=API_URL, to_ids=False)
            dates = data["details"]
            set_observation_window(obj, _date(dates.get("first_seen")), _date(dates.get("last_seen")))
            obj.add_reference(attribute["uuid"], "describes")
            event.add_object(obj)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except EmailRepError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "EmailRep request failed or returned invalid JSON."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid EmailRep request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
