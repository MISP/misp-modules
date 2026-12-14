import json
import re
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://hacker-news.firebaseio.com/v0/item/"
mispattributes = {"input": ["url", "link"], "format": "misp_standard"}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Hacker News Item",
    "description": "Resolve a Hacker News discussion link to its public story metadata.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Only the numeric ID of a news.ycombinator.com/item link is sent to the official API. No "
        "linked page is downloaded. Unavailable items return an annotation."
    ),
    "references": ["https://github.com/HackerNews/API"],
    "input": "url, link",
    "output": (
        "Returns a linked annotation with the item type, title, supplied publication date and "
        "external story URL when available."
    ),
}


def _expand(value):
    url = urlsplit(value)
    if url.scheme not in ("https", "http") or url.netloc.lower() != "news.ycombinator.com" or url.path != "/item":
        return {"error": "Expected a Hacker News item URL."}
    ids = parse_qs(url.query, keep_blank_values=True).get("id", [])
    if len(ids) != 1 or not re.fullmatch(r"[1-9][0-9]{0,14}", ids[0]):
        return {"error": "Expected a single numeric Hacker News item ID."}
    item_id = ids[0]
    response = requests.get(f"{API_URL}{item_id}.json", timeout=(5, 10), allow_redirects=False)
    if response.status_code != 200:
        return {"error": f"Hacker News Item returned HTTP {response.status_code}."}
    item = response.json()
    if item is None:
        return None
    if not isinstance(item, dict) or item.get("id") != int(item_id):
        return {"error": "Hacker News returned a different item."}
    if item.get("dead") or item.get("deleted"):
        return None
    kind = item["type"]
    if kind not in ("story", "comment", "job", "poll", "pollopt"):
        return {"error": "Unknown Hacker News item type."}
    text = f"Hacker News {kind} {item_id}"
    title = item.get("title")
    if isinstance(title, str) and title.strip():
        text += f": {title.strip()}"
    obj = MISPObject("annotation")
    obj.add_attribute("text", value=text, to_ids=False, disable_correlation=True)
    link = item.get("url")
    if isinstance(link, str) and urlsplit(link).scheme in ("http", "https") and urlsplit(link).hostname:
        obj.add_attribute("ref", value=link, to_ids=False)
    created = observation_datetime(item.get("time"))
    if created:
        obj.add_attribute("creation-date", value=created, to_ids=False)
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
                "text",
                value="Hacker News returned no accessible item for this link.",
                to_ids=False,
                disable_correlation=True,
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Hacker News Item request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Hacker News Item request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
