import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests
from pymisp import MISPObject

from . import check_input_attribute, standard_error_message

API_URL = "https://www.ransomlook.io/api"
NAME_TYPES = ("text", "freetext", "threat-actor")
_REFERENCES = ["https://www.ransomlook.io/", "https://www.ransomlook.io/doc/"]
_DATA_PATH = Path(__file__).resolve().parents[2] / "data"

_POST_FIELDS = {
    "title": ("post_title", "title", "name", "victim", "victim_name"),
    "entity-name": ("victim", "victim_name", "entity_name", "post_title", "title"),
    "ransomware-group": ("group_name", "group", "group_slug", "ransomware_group"),
    "description": ("description", "post_body", "body", "content", "summary"),
    "date": ("date", "updated", "last_seen", "last_update"),
    "date-published": ("published", "date_published"),
    "geo": ("country", "country_name", "country_code", "location", "geo"),
    "sector": ("sector", "industry", "activity"),
    "severity": ("severity",),
    "website": ("website", "domain", "fqdn"),
    "link": ("link", "url", "post_url", "source_url"),
    "leak-site-url": ("leak_site_url", "leak_url", "post_url", "url", "link"),
}


class RansomLookError(Exception):
    pass


def module_info(name, description, input_, output, features):
    return {
        "version": "1.0",
        "author": "MISP Project",
        "name": name,
        "description": description,
        "module-type": ["expansion"],
        "requirements": ["No API key required."],
        "features": features,
        "references": _REFERENCES.copy(),
        "input": input_,
        "output": output,
    }


def run_lookup(q, input_types, lookup):
    if q is False:
        return False
    try:
        try:
            request = json.loads(q)
        except (TypeError, ValueError):
            raise RansomLookError("The module request must be a JSON object.") from None
        if not isinstance(request, dict):
            raise RansomLookError("The module request must be a JSON object.")
        attribute = request.get("attribute")
        if not isinstance(attribute, dict) or not check_input_attribute(attribute):
            raise RansomLookError(
                f"{standard_error_message}, which should contain at least a type, a value and an UUID."
            )
        if attribute["type"] not in input_types:
            raise RansomLookError("Unsupported attribute type for this RansomLook lookup.")
        value = text_value(attribute["value"])
        if not value:
            raise RansomLookError("RansomLook requires a non-empty text attribute value.")
        config = request.get("config")
        if config is None:
            config = {}
        if not isinstance(config, dict):
            raise RansomLookError("The module configuration must be a JSON object.")

        objects = lookup(value, attribute["type"], config)
        if not objects:
            raise RansomLookError(f"No results found on RansomLook for this {attribute['type']} attribute.")
        for obj in objects:
            if attribute["uuid"]:
                obj.add_reference(attribute["uuid"], "related-to")
        return {"results": {"Object": [json.loads(obj.to_json()) for obj in objects]}}
    except RansomLookError as exc:
        return {"error": str(exc)}


def request_json(endpoint, params=None, *, missing_ok=False):
    try:
        response = requests.get(
            f"{API_URL}/{endpoint}",
            params=params,
            headers={"User-Agent": "misp-modules"},
            timeout=30,
        )
        response.raise_for_status()
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code
        if status == 404 and missing_ok:
            return None
        raise RansomLookError(f"RansomLook API returned HTTP status {status}.") from exc
    except requests.exceptions.Timeout as exc:
        raise RansomLookError("RansomLook API request timed out.") from exc
    except requests.exceptions.RequestException as exc:
        # Request exceptions can include the submitted attribute in the URL.
        raise RansomLookError("RansomLook API request failed.") from exc

    try:
        return response.json()
    except ValueError as exc:
        raise RansomLookError("RansomLook API returned an invalid JSON response.") from exc


def result_limit(config):
    value = config.get("max_results")
    if value is None or value == "" or (isinstance(value, str) and not value.strip()):
        return 50
    if isinstance(value, str):
        try:
            value = int(value)
        except ValueError:
            pass
    if type(value) is not int or not 1 <= value <= 250:
        raise RansomLookError("RansomLook max_results must be an integer from 1 to 250.")
    return value


def path_segment(value):
    if value in {".", ".."} or any(char in value for char in "/\\\r\n\x00"):
        raise RansomLookError("RansomLook lookup requires a single name or address.")
    return quote(value, safe="")


def text_value(value):
    if not isinstance(value, str):
        return None
    return value.strip().strip("\x00").strip() or None


def records(value):
    if isinstance(value, list):
        return (item for item in value if isinstance(item, dict) and item.get("private") is not True)
    return iter(())


def string_values(value):
    if not isinstance(value, list):
        return []
    return list(dict.fromkeys(clean for item in value if (clean := text_value(item))))


def date_value(value):
    value = text_value(value)
    if not value:
        return None
    # Express UTC as a numeric offset for Python 3.10 compatibility.
    if value.endswith("Z"):
        value = f"{value[:-1]}+00:00"
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return None
    return value


def new_object(name, *, bundled=False):
    kwargs = {"misp_objects_path_custom": _DATA_PATH} if bundled else {}
    obj = MISPObject(name, strict=True, standalone=False, **kwargs)
    obj.comment = "Source: RansomLook"
    return obj


def add(obj, relation, value, **kwargs):
    if value is not None:
        obj.add_attribute(relation, value=value, to_ids=False, **kwargs)


def http_url(value):
    value = text_value(value)
    if value and not any(char.isspace() or ord(char) < 32 for char in value):
        try:
            parsed = urlsplit(value)
            if parsed.scheme in {"http", "https"} and parsed.hostname and parsed.username is None:
                return value
        except ValueError:
            pass
    return None


def url_object(url, description=None):
    url = http_url(url)
    if not url:
        return None
    obj = new_object("url")
    add(obj, "url", url)
    add(obj, "text", description)
    return obj


def _post_value(value):
    if isinstance(value, list):
        return ", ".join(item for entry in value if (item := _post_value(entry))) or None
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    if isinstance(value, (int, float)):
        return str(value)
    return text_value(value)


def post_object(hit, *, group=None, legacy=False):
    obj = new_object("ransomware-group-post")
    for relation, keys in _POST_FIELDS.items():
        normalise = date_value if relation in {"date", "date-published"} else _post_value
        value = next((value for key in keys if (value := normalise(hit.get(key)))), None)
        if relation == "ransomware-group":
            value = value or group
        elif relation == "date-published" and legacy and not value:
            value = next(
                (stamp for key in ("discovered", "first_seen", "created") if (stamp := date_value(hit.get(key)))), None
            )
        add(obj, relation, value)

    discovery = date_value(hit.get("discovered")) or date_value(hit.get("first_seen"))
    if discovery:
        stamp = datetime.fromisoformat(discovery)
        obj.first_seen = stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)
    add(obj, "proof", http_url(hit.get("proof")))
    if any(
        attribute.object_relation in {"title", "description", "link", "website", "leak-site-url"}
        for attribute in obj.attributes
    ):
        return obj
    return None


def group_object(name, description=None, *, market=False):
    obj = new_object("organization" if market else "intrusion-set")
    add(obj, "name", name)
    add(obj, "description", description)
    if market:
        add(obj, "type-of-organization", "Underground market or forum")
    return obj
