import base64
import hashlib
import json
import os
import re
from ipaddress import ip_address
from urllib.parse import quote, urlsplit

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

CLOUD = "https://api.metadefender.com/v4"
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
IP_TYPES = ("ip-src", "ip-dst")
DNS_TYPES = ("domain", "hostname")
MAX_BYTES = 20 * 1024 * 1024
mispattributes = {
    "topics": ["File and media analysis", "Malware and file reputation"],
    "input": [*HASH_LENGTHS, *IP_TYPES, *DNS_TYPES, "url", "attachment", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file", "sandbox-report"],
    "analyst_data": False,
}
moduleconfig = ["apikey", "backend", "submit", "cloud_sample_sharing"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "OPSWAT MetaDefender",
    "description": "Retrieve MetaDefender reports and reputation or submit an attachment for analysis.",
    "module-type": ["expansion"],
    "logo": "",
    "requirements": ["requests", "pymisp", "MetaDefender API key"],
    "features": (
        "Cloud and Core support report lookups by hash or data ID. Cloud also supports IP, domain and URL "
        "reputation. File submission requires submit=true and returns a receipt. A server-configured Core API "
        "root and an optional Cloud sample-sharing setting are supported."
    ),
    "references": [
        "https://www.opswat.com/docs/mdcloud/metadefender-cloud-api-v4/ref",
        "https://www.opswat.com/docs/mdcore/operating",
    ],
    "input": "An MD5, SHA-1, SHA-256, IP, domain, URL, attachment or text attribute containing a data ID.",
    "output": "Linked sandbox-report, file and reputation annotation objects.",
}


class MetaDefenderError(ValueError):
    pass


def _boolean(config, name):
    value = config.get(name)
    if value is None or value == "":
        return False
    setting = str(value).strip().lower()
    if setting not in ("true", "false"):
        raise MetaDefenderError(f"{name} must be true or false.")
    return setting == "true"


def _connection(config):
    backend = config.get("backend") or "cloud"
    if backend not in ("cloud", "core"):
        raise MetaDefenderError("backend must be cloud or core.")
    url = CLOUD if backend == "cloud" else os.environ.get("MISP_METADEFENDER_CORE_URL", "").strip().rstrip("/")
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
    ):
        raise MetaDefenderError("Set MISP_METADEFENDER_CORE_URL to the HTTPS Core API root on the module server.")
    key = config.get("apikey")
    if not isinstance(key, str) or not re.fullmatch(r"[!-~]+", key.strip()):
        raise MetaDefenderError("A MetaDefender API key is required.")
    return backend, url, {"apikey": key.strip(), "Accept": "application/json"}


def _request(method, url, headers, **options):
    response = requests.request(method, url, headers=headers, timeout=(5, 25), allow_redirects=False, **options)
    if response.status_code == 404 and method == "GET":
        return None
    if response.status_code not in ((200, 201, 202) if method == "POST" else (200,)):
        raise MetaDefenderError(f"MetaDefender returned HTTP {response.status_code}.")
    data = response.json()
    if not isinstance(data, dict) or data.get("error"):
        raise MetaDefenderError("MetaDefender returned an unexpected response.")
    return data


def _hash(value, kind):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-fA-F]{{{HASH_LENGTHS[kind]}}}", value) is not None


def _data_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,255}", value):
        raise MetaDefenderError("A valid MetaDefender data ID is required.")
    return value


def _file(attribute):
    encoded = attribute.get("data")
    if not isinstance(encoded, str) or not encoded.strip() or len(encoded) > MAX_BYTES * 2:
        raise MetaDefenderError("Provide a nonempty Base64 attachment of at most 20 MiB.")
    content = base64.b64decode("".join(encoded.split()), validate=True)
    if not content or len(content) > MAX_BYTES:
        raise MetaDefenderError("Provide a nonempty Base64 attachment of at most 20 MiB.")
    filename = attribute["value"].replace("\\", "/").rsplit("/", 1)[-1]
    filename = re.sub(r"[^a-zA-Z0-9_. -]", "_", filename).strip(". ")[:200] or "attachment.bin"
    return filename, content


def _add_file(event, attribute, info):
    obj = MISPObject("file")
    if isinstance(name := info.get("display_name"), str) and name.strip():
        obj.add_attribute("filename", value=name, to_ids=False)
    for kind in HASH_LENGTHS:
        if _hash(value := info.get(kind), kind):
            obj.add_attribute(kind, value=value.lower(), to_ids=False)
    if obj.attributes:
        obj.add_reference(attribute["uuid"], "related-to")
        event.add_object(obj)


def _report(event, attribute, backend, url, data, receipt=False):
    obj = MISPObject("sandbox-report")
    relation = "on-premise-sandbox" if backend == "core" else "web-sandbox"
    obj.add_attribute(relation, value=f"OPSWAT MetaDefender {backend.title()}", to_ids=False)
    obj.add_attribute("sandbox-type", value="on-premise" if backend == "core" else "web", to_ids=False)
    obj.comment = "MetaDefender submission receipt" if receipt else "MetaDefender analysis report"
    if data.get("data_id"):
        obj.add_attribute("permalink", value=f"{url}/file/{_data_id(data['data_id'])}", to_ids=False)
    scan = data.get("scan_results")
    if isinstance(scan, dict):
        set_observation_window(obj, scan.get("start_time"), scan.get("start_time"))
        if scan.get("scan_all_result_a"):
            obj.add_attribute("results", value=str(scan["scan_all_result_a"]), to_ids=False)
    obj.add_attribute("raw-report", value=json.dumps(data, sort_keys=True), to_ids=False, disable_correlation=True)
    obj.add_reference(attribute["uuid"], "related-to")
    event.add_object(obj)
    if isinstance(info := data.get("file_info"), dict):
        _add_file(event, attribute, info)


def _report_lookup(event, attribute, backend, url, headers):
    kind, value = attribute["type"], attribute["value"].strip()
    if kind == "text":
        endpoint = f"file/{_data_id(value)}"
    else:
        if not _hash(value, kind):
            raise MetaDefenderError(f"A valid {kind.upper()} hash is required.")
        endpoint = f"hash/{value.lower()}"
    data = _request("GET", f"{url}/{endpoint}", headers)
    if data is None or (
        kind in HASH_LENGTHS and any(data.get(k) == "Not Found" for k in (value.lower(), value.upper()))
    ):
        return
    if kind == "text" and data.get("data_id", value) != value:
        raise MetaDefenderError("MetaDefender returned a different data ID.")
    if kind in HASH_LENGTHS and isinstance(info := data.get("file_info"), dict) and info.get(kind):
        match = info[kind]
        if not _hash(match, kind) or match.lower() != value.lower():
            raise MetaDefenderError("MetaDefender returned a different file hash.")
    if not isinstance(data.get("scan_results"), dict) and not data.get("data_id"):
        raise MetaDefenderError("MetaDefender returned an invalid scan report.")
    _report(event, attribute, backend, url, data)


def _reputation(event, attribute, url, headers):
    kind, value = attribute["type"], attribute["value"].strip()
    if kind in IP_TYPES:
        address = ip_address(value)
        if getattr(address, "scope_id", None):
            raise MetaDefenderError("Scoped IPv6 addresses cannot be queried.")
        kind, value = "ip", str(address)
    elif kind in DNS_TYPES:
        value = value.removesuffix(".").encode("idna").decode("ascii").lower()
        if len(value) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in value.split(".")
        ):
            raise MetaDefenderError("A valid DNS name is required.")
        kind = "domain"
    else:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("https", "http")
            or not parsed.hostname
            or parsed.username is not None
            or any(c.isspace() or ord(c) < 32 for c in value)
        ):
            raise MetaDefenderError("An HTTP(S) URL without user information or whitespace is required.")
    request_url = f"{url}/{kind}/{quote(value, safe='')}"
    data = _request("GET", request_url, headers)
    if data is None:
        return
    lookup_results = data.get("lookup_results")
    if not isinstance(lookup_results, dict):
        raise MetaDefenderError("MetaDefender returned an invalid reputation report.")
    obj = MISPObject("annotation")
    obj.comment = "OPSWAT MetaDefender Cloud reputation"
    obj.add_attribute("text", value=json.dumps(lookup_results, sort_keys=True), to_ids=False, disable_correlation=True)
    obj.add_attribute("ref", value=request_url, to_ids=False)
    obj.add_reference(attribute["uuid"], "describes")
    event.add_object(obj)


def _expand(event, attribute, config):
    backend, url, headers = _connection(config)
    kind = attribute["type"]
    if kind in HASH_LENGTHS or kind == "text":
        _report_lookup(event, attribute, backend, url, headers)
    elif kind == "attachment":
        if not _boolean(config, "submit"):
            raise MetaDefenderError("Set submit=true to submit attachments to MetaDefender.")
        name, content = _file(attribute)
        headers.update({"filename": name, "Content-Type": "application/octet-stream"})
        if backend == "cloud":
            headers["samplesharing"] = "1" if _boolean(config, "cloud_sample_sharing") else "0"
        data = _request("POST", f"{url}/file", headers, data=content)
        receipt = {
            "data_id": _data_id(data.get("data_id")),
            "status": "submitted",
            "file_info": {"display_name": name, "sha256": hashlib.sha256(content).hexdigest()},
        }
        _report(event, attribute, backend, url, receipt, receipt=True)
    elif backend == "core":
        raise MetaDefenderError("Reputation lookups require the Cloud backend.")
    else:
        _reputation(event, attribute, url, headers)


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
            or not isinstance(attribute["value"], str)
        ):
            raise MetaDefenderError("A supported attribute with a UUID and string value is required.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise MetaDefenderError("The config must be a JSON object.")
        event = MISPEvent()
        event.add_attribute(**{k: v for k, v in attribute.items() if k != "data"})
        _expand(event, attribute, config)
        result = json.loads(event.to_json())
        if "data" in attribute:
            result["Attribute"][0]["data"] = attribute["data"]
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except MetaDefenderError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "MetaDefender request failed or returned invalid JSON."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid MetaDefender request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
