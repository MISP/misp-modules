import json
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.duckduckgo.com/"
mispattributes = {
    "topics": ["Identity and OSINT"],
    "input": ["malware-type", "threat-actor", "campaign-name", "target-org"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "DuckDuckGo Instant Answer",
    "description": "Retrieve a short public reference for a threat, campaign or organization name.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Requests the Instant Answer JSON abstract for a single name. Unlike duckduckgo_search, "
        "this uses no search library and returns no web result list. Only use public names. "
        "Results may describe namesakes. Empty answers return an annotation."
    ),
    "references": ["https://duckduckgo.com/api"],
    "input": "malware-type, threat-actor, campaign-name, target-org",
    "output": "Returns a linked annotation with an abstract and source URL when available.",
}


def _expand(value):
    if len(value) > 200 or not value.isprintable():
        return {"error": "Expected a short public name."}
    response = requests.get(
        API_URL,
        params={"q": value, "format": "json", "no_html": 1, "skip_disambig": 1},
        timeout=(5, 10),
        allow_redirects=False,
    )
    if response.status_code not in (200, 202):
        return {"error": f"DuckDuckGo returned HTTP {response.status_code}."}
    data = response.json()
    abstract = data["AbstractText"]
    if not isinstance(abstract, str):
        return {"error": "Invalid DuckDuckGo abstract."}
    if not abstract.strip():
        return None
    obj = MISPObject("annotation")
    obj.comment = "DuckDuckGo Instant Answer"
    obj.add_attribute("text", value=abstract.strip()[:4096], to_ids=False, disable_correlation=True)
    ref = data.get("AbstractURL")
    if isinstance(ref, str) and urlsplit(ref).scheme in ("http", "https") and urlsplit(ref).hostname:
        obj.add_attribute("ref", value=ref, to_ids=False)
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
        result = _expand(attribute["value"].strip())
        if isinstance(result, dict):
            return result
        if result is None:
            result = MISPObject("annotation")
            result.add_attribute(
                "text", value="DuckDuckGo returned no Instant Answer abstract.", to_ids=False, disable_correlation=True
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "DuckDuckGo Instant Answer request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid DuckDuckGo Instant Answer request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
