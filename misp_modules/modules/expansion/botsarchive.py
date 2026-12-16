import json
import re
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.botsarchive.com/getBotID.php"
mispattributes = {
    "topics": ["Identity and OSINT"],
    "input": ["url", "link"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "BotsArchive Telegram Bot",
    "description": "Check a public Telegram bot link against the BotsArchive directory.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Only the public handle from a t.me or telegram.me link is sent. Start parameters and "
        "fragments are discarded. The module does not contact the bot. A directory listing does "
        "not establish trust."
    ),
    "references": ["https://botsarchive.com/docs.html"],
    "input": "url, link",
    "output": (
        "Returns an annotation with the listed bot name, directory ID and any available description and categories."
    ),
}


def _expand(value):
    url = urlsplit(value)
    match = re.fullmatch(r"/([A-Za-z][A-Za-z0-9_]{3,31})/?", url.path)
    if url.scheme not in ("http", "https") or url.netloc.lower() not in ("t.me", "telegram.me") or not match:
        return {"error": "Expected a public Telegram handle URL."}
    username = "@" + match[1]
    response = requests.get(API_URL, params={"username": username}, timeout=(5, 10), allow_redirects=False)
    if response.status_code != 200:
        return {"error": f"BotsArchive Telegram Bot returned HTTP {response.status_code}."}
    data = response.json()
    if data["ok"] == 0 and data.get("message") == "bot not found":
        return None
    if data["ok"] != 1 or not isinstance(data.get("result"), dict):
        return {"error": "BotsArchive lookup failed."}
    bot = data["result"]
    if (
        not isinstance(bot.get("username"), str)
        or bot["username"].lower() != username.lower()
        or type(bot.get("id")) is not int
    ):
        return {"error": "BotsArchive returned an unexpected bot."}
    lines = [f"BotsArchive entry {bot['id']} for {username}"]
    for field in ("name", "description"):
        if isinstance(bot.get(field), str) and bot[field].strip():
            lines.append(bot[field].strip())
    categories = bot.get("category")
    if isinstance(categories, list) and categories and all(isinstance(c, str) for c in categories):
        lines.append("Categories: " + ", ".join(categories))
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
        result = _expand(attribute["value"].strip())
        if isinstance(result, dict):
            return result
        if result is None:
            result = MISPObject("annotation")
            result.add_attribute(
                "text", value="BotsArchive did not list this handle.", to_ids=False, disable_correlation=True
            )
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "BotsArchive Telegram Bot request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid BotsArchive Telegram Bot request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
