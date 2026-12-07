import base64
import hashlib
import json
import os
from pathlib import Path

from pymisp import MISPEvent, MISPObject

import yara
from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

MAX_BYTES = 10 * 1024 * 1024
MAX_MATCHES = 100
mispattributes = {"input": ["attachment"], "format": "misp_standard"}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "YARA File Scan",
    "description": "Check a MISP attachment against administrator-configured local YARA rules.",
    "module-type": ["expansion"],
    "logo": "",
    "requirements": ["yara-python", "pymisp", "Local YARA rules selected by the module administrator"],
    "features": (
        "Set MISP_YARA_RULES to a local rule file or directory of rule files on the module server. Returns a yara "
        "object for each matched rule with the attachment hash, rule namespace and tags. Derived objects inherit "
        "the source attachment's first_seen and last_seen when known."
    ),
    "references": ["https://yara.readthedocs.io/en/stable/yarapython.html"],
    "input": "One attachment attribute with Base64-encoded data, up to 10 MiB decoded.",
    "output": "Linked yara objects with the detected rule name and match context.",
}


class ScanError(ValueError):
    pass


def _attachment(attribute):
    data = attribute.get("data")
    if not isinstance(data, str) or not data.strip():
        raise ScanError("Base64-encoded attachment data is required.")
    if len(data) > 2 * MAX_BYTES:
        raise ScanError("The attachment exceeds the 10 MiB scan limit.")
    decoded = base64.b64decode("".join(data.split()), validate=True)
    if not decoded or len(decoded) > MAX_BYTES:
        raise ScanError("Provide a nonempty attachment of at most 10 MiB.")
    return decoded


def _rules():
    location = os.environ.get("MISP_YARA_RULES", "")
    if not location or not Path(location).is_absolute():
        raise ScanError("Set MISP_YARA_RULES to an absolute rule file or directory path on the module server.")
    path = Path(location)
    paths = sorted(path.iterdir()) if path.is_dir() else [path]
    files = {p.name: str(p) for p in paths if p.is_file() and p.suffix.lower() in (".yar", ".yara")}
    if not files:
        raise ScanError("No .yar or .yara files are configured for the scan.")
    return yara.compile(filepaths=files, includes=False)


def _objects(event, attribute, data, matches):
    digest = hashlib.sha256(data).hexdigest()
    for match in matches[:MAX_MATCHES]:
        obj = MISPObject("yara")
        obj.comment = "Local YARA rule match"
        obj.add_attribute("yara-rule-name", value=match.rule, to_ids=False)
        obj.add_attribute("sha256", value=digest, to_ids=False)
        obj.add_attribute(
            "context",
            value=json.dumps({"namespace": match.namespace, "tags": match.tags}),
            to_ids=False,
            disable_correlation=True,
        )
        set_observation_window(obj, attribute.get("first_seen"), attribute.get("last_seen"))
        obj.add_reference(attribute["uuid"], "related-to")
        event.add_object(obj)
    if len(matches) > MAX_MATCHES:
        obj = MISPObject("annotation")
        obj.add_attribute(
            "text",
            value=f"Showing {MAX_MATCHES} of {len(matches)} YARA matches.",
            to_ids=False,
            disable_correlation=True,
        )
        obj.add_reference(attribute["uuid"], "describes")
        event.add_object(obj)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or attribute["type"] != "attachment":
            raise ScanError("An attachment attribute with a UUID is required.")
        sample = _attachment(attribute)
        matches = _rules().match(data=sample, timeout=10)
        event = MISPEvent()
        event.add_attribute(**{k: v for k, v in attribute.items() if k != "data"})
        _objects(event, attribute, sample, matches)
        result = json.loads(event.to_json())
        result["Attribute"][0]["data"] = attribute["data"]
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except ScanError as exc:
        return {"error": str(exc)}
    except yara.TimeoutError:
        return {"error": "The YARA attachment scan timed out."}
    except (yara.Error, OSError):
        return {"error": "Could not compile or run the configured YARA rules."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid YARA scan request or attachment data."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=[])
