import gzip
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://checkurl.phishtank.com/checkurl/"
REFERENCE = "https://phishtank.org/api_info.php"
MAX_SNAPSHOT = 64 * 1024 * 1024
mispattributes = {
    "topics": ["Blocklists and reputation", "Email and phishing", "URLs and web archives"],
    "input": ["url"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "phishing"],
    "analyst_data": False,
}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "PhishTank URL Lookup",
    "description": "Check a URL against PhishTank.",
    "module-type": ["expansion", "hover"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Queries the PhishTank checkurl API or a local online-valid JSON snapshot. Returns a phishing object "
        "and a linked annotation, with source-reported submission and verification dates when available."
    ),
    "references": [REFERENCE, "https://phishtank.org/developer_info.php"],
    "input": "An HTTP or HTTPS URL.",
    "output": "A lookup annotation and a linked phishing object for a listed URL.",
}


class PhishTankError(ValueError):
    pass


def _url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 8192 or any(c.isspace() or ord(c) < 32 for c in value):
        raise PhishTankError("A valid HTTP or HTTPS URL is required.")
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None or parts.port == 0:
        raise PhishTankError("A valid HTTP or HTTPS URL without user information is required.")
    return value


def _boolean(value):
    if value in (True, "y", "yes", "true", "1"):
        return True
    if value in (False, "n", "no", "false", "0"):
        return False
    return None


def _api(value, config):
    token = config.get("apikey")
    params = {"url": value, "format": "json"}
    if token not in (None, ""):
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,256}", token):
            raise PhishTankError("apikey must be a string without whitespace.")
        params["app_key"] = token
    response = requests.post(
        API_URL,
        data=params,
        headers={"User-Agent": "phishtank/MISP", "Accept": "application/json"},
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise PhishTankError(f"PhishTank returned HTTP {response.status_code}.")
    data = response.json()
    row = data.get("results") if isinstance(data, dict) else None
    if not isinstance(row, dict) or (listed := _boolean(row.get("in_database"))) is None:
        raise PhishTankError("PhishTank returned an invalid URL lookup response.")
    if row.get("url") not in (None, value) or (listed and row.get("url") != value):
        raise PhishTankError("PhishTank returned a different URL than requested.")
    return row if listed else None


def _snapshot(path, value):
    path = Path(path)
    if not path.is_file():
        raise PhishTankError("MISP_PHISHTANK_FEED must point to a readable JSON snapshot.")
    op = gzip.open if path.suffix == ".gz" else open
    with op(path, "rb") as stream:
        body = stream.read(MAX_SNAPSHOT + 1)
    if len(body) > MAX_SNAPSHOT:
        raise PhishTankError("The PhishTank snapshot exceeds 64 MiB uncompressed.")
    data = json.loads(body)
    if not isinstance(data, list):
        raise PhishTankError("The PhishTank snapshot must contain a JSON array.")
    return next((row for row in data if isinstance(row, dict) and row.get("url") == value), None)


def _phishing(event, attribute, value, row):
    verified = _boolean(row.get("verified"))
    valid = _boolean(row.get("valid"))
    online = _boolean(row.get("online"))
    submission = observation_datetime(row.get("submitted_at", row.get("submission_time")))
    verification = observation_datetime(row.get("verified_at", row.get("verification_time")))
    obj = MISPObject("phishing")
    status_text = {True: "Yes", False: "No"}
    for relation, field in {
        "url": value,
        "verified": status_text.get(verified),
        "online": status_text.get(online),
        "submission-time": submission,
        "verification-time": verification,
    }.items():
        if field is not None:
            obj.add_attribute(relation, value=field, to_ids=False)
    if re.fullmatch(r"[0-9]{1,24}", str(row.get("phish_id"))):
        obj.add_attribute("phishtank-id", value=str(row["phish_id"]), to_ids=False)
        obj.add_attribute(
            "phishtank-detail-url",
            value=f"https://phishtank.org/phish_detail.php?phish_id={row['phish_id']}",
            to_ids=False,
        )
    if isinstance(target := row.get("target"), str) and target:
        obj.add_attribute("target", value=target[:256], to_ids=False)
    set_observation_window(obj, submission, verification if verified and (valid or online) else None)
    obj.add_reference(attribute["uuid"], "related-to")
    event.add_object(obj)
    return obj


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request["attribute"]
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or attribute["type"] != "url":
            raise PhishTankError("A URL attribute with a UUID is required.")
        value = _url(attribute["value"])
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise PhishTankError("The config must be a JSON object.")
        path = os.getenv("MISP_PHISHTANK_FEED")
        row = _snapshot(path, value) if path else _api(value, config)

        event = MISPEvent()
        event.add_attribute(**attribute)
        report = MISPObject("annotation")
        report.comment = "PhishTank URL lookup"
        report.add_attribute("ref", value=REFERENCE, to_ids=False)
        details = {"listed": row is not None, "source": "local online-valid snapshot" if path else "PhishTank API"}
        reference_uuid = attribute["uuid"]
        if row is not None:
            details["verified"] = _boolean(row.get("verified"))
            details["valid"] = _boolean(row.get("valid"))
            matched = _phishing(event, attribute, value, row)
            reference_uuid = matched.uuid
            set_observation_window(report, getattr(matched, "first_seen", None), getattr(matched, "last_seen", None))
        report.add_attribute("text", value=json.dumps(details), to_ids=False, disable_correlation=True)
        report.add_reference(reference_uuid, "describes")
        event.add_object(report)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except PhishTankError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "PhishTank request failed or returned invalid JSON."}
    except (OSError, EOFError, KeyError, TypeError, ValueError):
        return {"error": "Invalid PhishTank configuration, request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
