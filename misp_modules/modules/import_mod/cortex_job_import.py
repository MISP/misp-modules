import base64
import binascii
import json
import re
from ipaddress import ip_address
from urllib.parse import urlsplit

from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

REPORT_API = "https://github.com/TheHive-Project/Cortex/blob/master/app/org/thp/cortex/controllers/JobCtrl.scala"
MAX_REPORT = 5 * 1024 * 1024
MAX_ARTIFACTS = 1000
HASHES = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Cortex Job Report Import",
    "description": "Import a saved TheHive Cortex job report into MISP.",
    "module-type": ["import"],
    "data-source": "internal",
    "requirements": ["pymisp"],
    "references": [REPORT_API],
    "features": (
        "Works offline with saved Cortex job reports and successful worker reports. Imports report summary, job timings"
        " and linked structured observables. The optional include_full setting attaches the JSON worker details."
    ),
    "input": "A saved Cortex job or worker report in JSON format.",
    "output": "A report annotation and linked MISP objects.",
}


class CortexReportError(ValueError):
    pass


def _load(request):
    data = request.get("data")
    if not isinstance(data, str) or not data:
        raise CortexReportError("Upload a Cortex report JSON file.")
    if len(data) > 4 * ((MAX_REPORT + 2) // 3):
        raise CortexReportError("Cortex report files are limited to 5 MiB.")
    body = base64.b64decode(data, validate=True)
    if len(body) > MAX_REPORT:
        raise CortexReportError("Cortex report files are limited to 5 MiB.")
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise CortexReportError("A Cortex report must be a JSON object.")
    report = payload.get("report", payload)
    if not isinstance(report, dict) or report.get("success") is not True:
        raise CortexReportError("A completed, successful Cortex report is required.")
    if "full" not in report or not isinstance(report.get("summary", {}), dict):
        raise CortexReportError("A Cortex report must contain a 'full' field and an optional summary object.")
    artifacts = report.get("artifacts", [])
    if not isinstance(artifacts, list) or len(artifacts) > MAX_ARTIFACTS:
        raise CortexReportError("A Cortex report can contain up to 1000 artifacts in a JSON array.")
    return payload, report, artifacts


def _hostname(value):
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")
    ):
        return name
    raise ValueError("Invalid host name")


def _fields(row):
    kind, value = row.get("dataType"), row.get("data")
    if kind == "file":
        attachment = row.get("attachment")
        if isinstance(attachment, dict) and isinstance(attachment.get("name"), str) and attachment["name"].strip():
            return "file", {
                "filename": attachment["name"],
                "mimetype": attachment.get("contentType") if isinstance(attachment.get("contentType"), str) else None,
                "size-in-bytes": (
                    attachment.get("size") if type(attachment.get("size")) is int and attachment["size"] >= 0 else None
                ),
            }
        if isinstance(row.get("filename"), str) and row["filename"].strip():
            return "file", {"filename": row["filename"]}
    if not isinstance(value, str) or not (value := value.strip()) or len(value) > 4096:
        return None
    if kind == "ip":
        address = ip_address(value)
        return ("ip-port", {"ip": str(address)}) if not getattr(address, "scope_id", None) else None
    if kind in ("domain", "fqdn", "hostname"):
        return "domain-ip", {"domain" if kind == "domain" else "hostname": _hostname(value)}
    if kind == "url":
        url = urlsplit(value)
        if (
            url.scheme in ("http", "https", "ftp")
            and url.hostname
            and not any(c.isspace() or ord(c) < 32 for c in value)
        ):
            return "url", {"url": value}
    if (
        kind in ("mail", "email")
        and len(value) <= 254
        and re.fullmatch(r"[^\s@<>\x00-\x1f]+@[^\s@<>\x00-\x1f]+", value)
    ):
        return "user-account", {"email": value}
    if kind in ("hash", *HASHES.values()) and re.fullmatch(r"[0-9A-Fa-f]+", value):
        relation = HASHES.get(len(value))
        if relation and kind in ("hash", relation):
            return "file", {relation: value.lower()}
    if kind == "filename":
        return "file", {"filename": value}
    return None


def _add_observable(event, source, row, relationship):
    if not isinstance(row, dict):
        return False
    try:
        matched = _fields(row)
    except ValueError:
        return False
    if not matched:
        return False
    template, attributes = matched
    obj = MISPObject(template)
    metadata = {k: row[k] for k in ("dataType", "message", "tags", "tlp") if row.get(k) is not None}
    obj.comment = f"Cortex {relationship}: {json.dumps(metadata, ensure_ascii=False)}"
    for relation, value in attributes.items():
        if value is not None:
            obj.add_attribute(relation, value=value, to_ids=False)
    set_observation_window(obj, row.get("first_seen"), row.get("last_seen"))
    obj.add_reference(source.uuid, relationship)
    event.add_object(obj)
    return True


def _job_date(value):
    # Cortex serializes job dates as epoch milliseconds.
    timestamp = observation_datetime(value / 1000 if type(value) in (int, float) else value)
    return timestamp.isoformat() if timestamp else None


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        if not isinstance(request, dict):
            raise CortexReportError("A Cortex report import request must be a JSON object.")
        payload, report, artifacts = _load(request)
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise CortexReportError("The config must be a JSON object.")
        event = MISPEvent()
        source = MISPObject("annotation")
        source.comment = "Cortex job report"
        source.add_attribute("ref", value=REPORT_API, to_ids=False)
        event.add_object(source)
        found_input = payload is not report and _add_observable(event, source, payload, "analyzed-by")
        imported = sum(_add_observable(event, source, row, "extracted-from") for row in artifacts)
        job = {
            key: payload[key]
            for key in ("id", "_id", "status", "workerName", "analyzerName", "type", "tlp", "pap")
            if key in payload
        }
        for key in ("startDate", "endDate"):
            if timestamp := _job_date(payload.get(key)):
                job[key] = timestamp
        context = {
            "job": job,
            "summary": report.get("summary", {}),
            "artifacts_imported": imported,
            "artifacts_skipped": len(artifacts) - imported,
        }
        if payload is not report and not found_input:
            context["input_type"] = payload.get("dataType")
        source.add_attribute(
            "text", value=json.dumps(context, ensure_ascii=False), to_ids=False, disable_correlation=True
        )
        if config.get("include_full") in (True, "true", "1"):
            content = json.dumps(report["full"], ensure_ascii=False).encode()
            source.add_attribute(
                "attachment",
                value="cortex-worker-details.json",
                data=base64.b64encode(content).decode(),
                to_ids=False,
                disable_correlation=True,
            )
        return {"results": {"Object": json.loads(event.to_json())["Object"]}}
    except CortexReportError as exc:
        return {"error": str(exc)}
    except (binascii.Error, RecursionError, TypeError, ValueError):
        return {"error": "Invalid encoded Cortex report or JSON."}


def introspection():
    return {
        "topics": ["Automation and workflows"],
        "inputSource": ["file"],
        "output": ["MISP objects"],
        "format": "misp_standard",
        "userConfig": {
            "include_full": {"type": "Boolean", "message": "Attach the full worker JSON data to the MISP report"},
        },
    }


def version():
    return dict(moduleinfo, config=[])
