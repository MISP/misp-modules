import json
import math
import os
import re
from urllib.parse import urlsplit

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime

from . import check_input_attribute

API_URL = "https://app.opencve.io/api/v2"
mispattributes = {
    "topics": ["Vulnerabilities and advisories"],
    "input": ["vulnerability"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "vulnerability", "weakness"],
    "analyst_data": False,
}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "OpenCVE Lookup",
    "description": "Enrich a CVE identifier using the OpenCVE v2 catalog API.",
    "module-type": ["expansion", "hover"],
    "logo": "",
    "requirements": ["requests", "pymisp", "OpenCVE Organization API token"],
    "features": (
        "Returns a vulnerability object, associated weakness objects and an annotation for provider metrics, "
        "vendors and products. Creation and update dates stay in their matching MISP relations. The server may set "
        "OPENCVE_API_URL for a self-hosted v2 instance."
    ),
    "references": ["https://docs.opencve.io/api/"],
    "input": "A vulnerability attribute containing a CVE identifier.",
    "output": "Linked vulnerability, weakness and annotation objects.",
}


class OpenCVEError(ValueError):
    pass


def _lookup(cve, token):
    base_url = os.environ.get("OPENCVE_API_URL", API_URL).strip().rstrip("/")
    parsed = urlsplit(base_url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
    ):
        raise OpenCVEError("OPENCVE_API_URL must be an HTTPS API root without user information, query or fragment.")
    url = f"{base_url}/cves/{cve}"
    response = requests.get(
        url,
        params={"include": "references"},
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    if response.status_code == 404:
        return url, None
    if response.status_code != 200:
        raise OpenCVEError(f"OpenCVE returned HTTP {response.status_code}.")
    data = response.json()
    if not isinstance(data, dict) or data.get("cve_id") != cve:
        raise OpenCVEError("OpenCVE returned an unexpected CVE record.")
    return url, data


def _add_score(obj, metrics):
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
        section = metrics.get(key)
        data = section.get("data") if isinstance(section, dict) else None
        if not isinstance(data, dict):
            continue
        score = data.get("score")
        if type(score) not in (int, float) or not math.isfinite(score) or not 0 <= score <= 10:
            continue
        obj.add_attribute("cvss-score", value=score, to_ids=False)
        if isinstance(vector := data.get("vector"), str) and vector:
            obj.add_attribute("cvss-string", value=vector, to_ids=False)
        return


def _expand(event, attribute, cve, url, data):
    obj = MISPObject("vulnerability")
    obj.comment = "OpenCVE v2 catalog record"
    obj.add_attribute("id", value=cve, to_ids=False)
    obj.add_attribute("references", value=url, to_ids=False)
    for relation, field in (("summary", "title"), ("description", "description")):
        if isinstance(value := data.get(field), str) and value.strip():
            obj.add_attribute(relation, value=value, to_ids=False)
    for relation, field in (("created", "created_at"), ("modified", "updated_at")):
        if (value := observation_datetime(data.get(field))) is not None:
            obj.add_attribute(relation, value=value, to_ids=False)
    metrics = data.get("metrics")
    if isinstance(metrics, dict):
        _add_score(obj, metrics)
    obj.add_reference(attribute["uuid"], "related-to")
    event.add_object(obj)

    weaknesses = data.get("weaknesses")
    if isinstance(weaknesses, list):
        identifiers = dict.fromkeys(v for v in weaknesses if isinstance(v, str) and re.fullmatch(r"CWE-[0-9]+", v))
        for identifier in list(identifiers)[:100]:
            weakness = MISPObject("weakness")
            weakness.add_attribute("id", value=identifier, to_ids=False)
            weakness.add_reference(obj.uuid, "related-to")
            event.add_object(weakness)

    source_fields = {key: data[key] for key in ("metrics", "vendors", "weaknesses", "references") if key in data}
    if source_fields:
        context = MISPObject("annotation")
        context.comment = "OpenCVE catalog context, including reported KEV and EPSS data when present"
        context.add_attribute(
            "text", value=json.dumps(source_fields, sort_keys=True), to_ids=False, disable_correlation=True
        )
        context.add_attribute("ref", value=url, to_ids=False)
        context.add_reference(obj.uuid, "describes")
        event.add_object(context)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if (
            not isinstance(attribute, dict)
            or not check_input_attribute(attribute)
            or attribute["type"] != "vulnerability"
            or not isinstance(attribute["value"], str)
        ):
            raise OpenCVEError("A vulnerability attribute containing a CVE ID is required.")
        cve = attribute["value"].strip().upper()
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,11}", cve):
            raise OpenCVEError("A valid CVE identifier is required.")
        config = request.get("config") or {}
        token = config.get("apikey") if isinstance(config, dict) else None
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token.strip()):
            raise OpenCVEError("An OpenCVE Organization API token is required in apikey.")
        event = MISPEvent()
        event.add_attribute(**attribute)
        url, data = _lookup(cve, token.strip())
        if data is not None:
            _expand(event, attribute, cve, url, data)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except OpenCVEError as exc:
        return {"error": str(exc)}
    except requests.RequestException:
        return {"error": "OpenCVE request failed or returned invalid JSON."}
    except (ValueError, TypeError, KeyError, OverflowError):
        return {"error": "Invalid OpenCVE lookup request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
