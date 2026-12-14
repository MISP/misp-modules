import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://scorecard.api.mywot.com/v3/targets"
mispattributes = {"input": ["domain", "hostname"], "format": "misp_standard"}
moduleconfig = ["user_id", "apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Web of Trust Reputation",
    "description": "Retrieve a domain safety assessment from the Web of Trust v3 API.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Web of Trust Reputation credentials"],
    "features": (
        "Sends a single normalized name. The WOT user ID and API key are sent in request headers. "
        "Treat UNKNOWN as inconclusive. No URL paths or page content are sent."
    ),
    "references": ["https://support.mywot.com/hc/en-us/articles/360024398673-3-Using-the-API"],
    "input": "domain, hostname",
    "output": (
        "Returns an annotation containing the safety status, available reputation score, "
        "confidence and category labels."
    ),
}


def _domain(value):
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    labels = name.split(".")
    if (
        len(labels) < 2
        or len(name) > 253
        or labels[-1].isdigit()
        or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
    ):
        raise ValueError
    return name


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure user_id and apikey for Web of Trust Reputation."}
    user_id = config["user_id"].strip()
    apikey = config["apikey"].strip()
    name = _domain(value)
    response = requests.get(
        API_URL,
        params={"t": name},
        headers={"x-user-id": user_id, "x-api-key": apikey},
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code != 200:
        return {"error": f"Web of Trust Reputation returned HTTP {response.status_code}."}
    rows = response.json()
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        return {"error": "Invalid WOT result set."}
    row = rows[0]
    if not isinstance(row.get("target"), str) or _domain(row["target"]) != name:
        return {"error": "Unexpected WOT target."}
    safety = row["safety"]
    status = safety["status"]
    if status not in ("SAFE", "NOT_SAFE", "SUSPICIOUS", "UNKNOWN"):
        return {"error": "Invalid WOT safety status."}
    lines = [f"WOT safety: {status}"]
    for label, score in (
        ("Reputation", safety.get("reputations", safety.get("reputation"))),
        ("Confidence", safety.get("confidence")),
    ):
        if type(score) is int and 0 <= score <= 100:
            lines.append(f"{label}: {score}/100")
    categories = row.get("categories")
    if isinstance(categories, list):
        for category in categories[:10]:
            if isinstance(category, dict) and isinstance(category.get("name"), str):
                lines.append("Category: " + category["name"][:100])
    obj = MISPObject("annotation")
    obj.add_attribute("text", value="\n".join(lines), to_ids=False, disable_correlation=True)
    return obj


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
            or not isinstance(attribute["uuid"], str)
            or not isinstance(attribute["value"], str)
            or not attribute["value"].strip()
        ):
            return {"error": "Expected a supported MISP attribute with a value and UUID."}
        UUID(attribute["uuid"])
        event = MISPEvent()
        source = event.add_attribute(**attribute)
        result = _expand(attribute["value"].strip(), request.get("config"))
        if isinstance(result, dict):
            return result
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Web of Trust Reputation request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Web of Trust Reputation request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
