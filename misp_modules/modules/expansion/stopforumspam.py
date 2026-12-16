import json
import re
from ipaddress import ip_address

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.stopforumspam.org/api"
USAGE_URL = "https://www.stopforumspam.com/usage"
IP_TYPES = ("ip-src", "ip-dst")
EMAIL_TYPES = ("email-src", "email-dst", "email")
mispattributes = {
    "topics": ["Blocklists and reputation", "Email and phishing"],
    "input": [*IP_TYPES, *EMAIL_TYPES],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "StopForumSpam",
    "description": "Check StopForumSpam for existing IP address or email abuse reports.",
    "module-type": ["expansion", "hover"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Returns a linked annotation with report count, confidence and Tor or blocklist context when available. "
        "Only provider-reported observation dates are used. Lookups send the attribute value to StopForumSpam."
    ),
    "references": [USAGE_URL],
    "input": "An IP address or email address.",
    "output": "A linked StopForumSpam annotation.",
}


class StopForumSpamError(ValueError):
    pass


def _target(attribute):
    value = attribute["value"]
    if not isinstance(value, str) or not value.strip():
        raise StopForumSpamError("An IP or email address is required.")
    value = value.strip()
    if attribute["type"] in IP_TYPES:
        address = ip_address(value)
        if getattr(address, "scope_id", None):
            raise StopForumSpamError("StopForumSpam does not support scoped IPv6 addresses.")
        return "ip", str(address)
    if len(value) > 254 or not re.fullmatch(r"[^\s@<>\x00-\x1f]+@[^\s@<>\x00-\x1f]+", value):
        raise StopForumSpamError("A valid email address is required.")
    return "email", value


def _lookup(field, value):
    response = requests.get(
        API_URL, params={field: value, "json": 1, "confidence": 1, "unix": 1}, timeout=(5, 15), allow_redirects=False
    )
    if response.status_code != 200:
        raise StopForumSpamError(f"StopForumSpam returned HTTP {response.status_code}.")
    data = response.json()
    if not isinstance(data, dict) or data.get("success") not in (True, 1, "1"):
        raise StopForumSpamError("StopForumSpam could not complete the lookup.")
    row = data.get(field)
    if not isinstance(row, dict) or type(row.get("appears")) not in (bool, int) or row["appears"] not in (0, 1):
        raise StopForumSpamError("StopForumSpam returned an invalid report.")
    returned = row.get("value")
    if not isinstance(returned, str):
        raise StopForumSpamError("StopForumSpam did not identify the queried observable.")
    if field == "ip":
        returned = str(ip_address(returned))
    if returned.casefold() != value.casefold():
        raise StopForumSpamError("StopForumSpam returned a different observable than requested.")
    return row


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request["attribute"]
        if (
            not isinstance(attribute, dict)
            or not check_input_attribute(attribute)
            or attribute["type"] not in mispattributes["input"]
        ):
            raise StopForumSpamError("A supported attribute with a UUID is required.")
        field, value = _target(attribute)
        row = _lookup(field, value)
        event = MISPEvent()
        event.add_attribute(**attribute)
        report = MISPObject("annotation")
        report.comment = "StopForumSpam lookup"
        report.add_attribute("ref", value=USAGE_URL, to_ids=False)
        context = {key: row[key] for key in ("frequency", "confidence", "torexit", "blacklisted") if key in row}
        context["appears"] = bool(row["appears"])
        blocklisted = row.get("frequency") in (255, "255") or row.get("blacklisted") in (True, 1, "1")
        if blocklisted:
            context["blacklisted"] = True
        if row["appears"] and not blocklisted:
            set_observation_window(report, row.get("firstseen"), row.get("lastseen"))
        report.add_attribute("text", value=json.dumps(context, sort_keys=True), to_ids=False, disable_correlation=True)
        report.add_reference(attribute["uuid"], "describes")
        event.add_object(report)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except StopForumSpamError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "StopForumSpam request failed or returned invalid JSON."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid StopForumSpam lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=[])
