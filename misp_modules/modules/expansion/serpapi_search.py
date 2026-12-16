import json
import re
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://serpapi.com/search.json"
NO_RESULTS_MESSAGE = "Google hasn't returned any results for this query."
mispattributes = {
    "topics": ["Identity and OSINT"],
    "input": ["malware-type", "threat-actor", "campaign-name"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.1",
    "author": "MISP Project",
    "name": "SerpApi Threat References",
    "description": "Find public references for a supplied malware, campaign or threat actor name.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "SerpApi Threat References credentials"],
    "features": (
        "Submits a single quoted public name to Google Search via SerpApi. Never submit "
        "confidential event data. Neither search snippets nor remote pages are fetched "
        "separately. The API key is sent in the query string and may appear in HTTP debug logs."
    ),
    "references": ["https://serpapi.com/search-api", "https://serpapi.com/api-status-and-error-codes"],
    "input": "malware-type, threat-actor, campaign-name",
    "output": "Returns an annotation with up to five candidate titles and reference links for analyst review.",
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for SerpApi Threat References."}
    apikey = config["apikey"].strip()
    if not 2 <= len(value) <= 120 or not re.fullmatch(r"[\w .+()/'-]+", value) or not any(c.isalpha() for c in value):
        return {"error": "Expected a public threat name."}
    response = requests.get(
        API_URL,
        params={"engine": "google", "q": f'"{value}"', "api_key": apikey},
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code != 200:
        return {"error": f"SerpApi Threat References returned HTTP {response.status_code}."}
    data = response.json()
    if data["search_metadata"]["status"] != "Success":
        return {"error": "SerpApi search failed."}
    items = data.get("organic_results", [])
    if not isinstance(items, list):
        return {"error": "Invalid SerpApi organic results."}
    # SerpApi also uses the error field for successful Google searches with no matches.
    error = data.get("error")
    if error and (items or error != NO_RESULTS_MESSAGE):
        return {"error": "SerpApi search failed."}
    if not items:
        return None
    links = {}
    for item in items[:5]:
        title, link = item["title"], item["link"]
        if not isinstance(title, str) or not title.strip() or not isinstance(link, str) or not link.isprintable():
            continue
        url = urlsplit(link)
        if (
            url.scheme in ("https", "http")
            and url.hostname
            and url.username is None
            and not any(c.isspace() for c in link)
        ):
            links[link] = " ".join(title.split())
    if not links:
        return {"error": "SerpApi returned no valid reference links."}
    obj = MISPObject("annotation")
    text = "SerpApi candidate references\n" + "\n".join(links.values())
    obj.add_attribute("text", value=text, to_ids=False, disable_correlation=True)
    for link in links:
        obj.add_attribute("ref", value=link, to_ids=False, disable_correlation=True)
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
        if result is None:
            result = MISPObject("annotation")
            result.add_attribute(
                "text", value="SerpApi returned no organic references.", to_ids=False, disable_correlation=True
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "SerpApi Threat References request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid SerpApi Threat References request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
