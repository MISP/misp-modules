import json
import re
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://youtube.googleapis.com/youtube/v3/videos"
mispattributes = {
    "topics": ["File and media analysis", "Identity and OSINT"],
    "input": ["url", "link"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "YouTube Video Metadata",
    "description": "Look up a supplied YouTube video link using the YouTube Data API.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "YouTube Video Metadata credentials"],
    "features": (
        "Extracts one video ID from a watch or youtu.be URL. No tracking parameters, video files "
        "or viewer information are requested. Publication is recorded as creation-date, separate "
        "from observations. Follow the YouTube API retention and refresh rules when storing "
        "results."
    ),
    "references": ["https://developers.google.com/youtube/v3/docs/videos/list"],
    "input": "url, link",
    "output": "Returns an annotation containing the video title and available publication time.",
}


def _expand(value, config):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for YouTube Video Metadata."}
    apikey = config["apikey"].strip()
    url = urlsplit(value)
    host = url.netloc.lower()
    video_id = ""
    if host in ("youtube.com", "www.youtube.com", "m.youtube.com") and url.path == "/watch":
        ids = parse_qs(url.query, keep_blank_values=True).get("v", [])
        if len(ids) == 1:
            video_id = ids[0]
    elif host == "youtu.be":
        video_id = url.path[1:]
    if url.scheme not in ("http", "https") or not re.fullmatch(r"[a-zA-Z0-9_-]{11}", video_id):
        return {"error": "Expected a YouTube watch or youtu.be URL with a single video ID."}
    response = requests.get(
        API_URL,
        params={"part": "snippet", "id": video_id, "fields": "items(id,snippet(title,publishedAt))"},
        headers={"X-Goog-Api-Key": apikey},
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code != 200:
        return {"error": f"YouTube Video Metadata returned HTTP {response.status_code}."}
    items = response.json()["items"]
    if not isinstance(items, list):
        return {"error": "Invalid YouTube video list."}
    if not items:
        return None
    if len(items) != 1 or items[0]["id"] != video_id:
        return {"error": "YouTube did not return the requested video."}
    snippet = items[0]["snippet"]
    title = snippet["title"]
    if not isinstance(title, str) or not title.strip():
        return {"error": "Missing YouTube video title."}
    obj = MISPObject("annotation")
    obj.add_attribute(
        "text", value=f"YouTube video {video_id}: {title.strip()}", to_ids=False, disable_correlation=True
    )
    created = observation_datetime(snippet.get("publishedAt"))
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
        result = _expand(attribute["value"].strip(), request.get("config"))
        if isinstance(result, dict):
            return result
        if result is None:
            result = MISPObject("annotation")
            result.add_attribute(
                "text", value="YouTube returned no public video for this link.", to_ids=False, disable_correlation=True
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "YouTube Video Metadata request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid YouTube Video Metadata request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
