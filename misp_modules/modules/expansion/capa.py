import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

MAX_BYTES = 10 * 1024 * 1024
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_RULES = 100
mispattributes = {"input": ["attachment"], "format": "misp_standard"}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "capa Attachment Analysis",
    "description": "Use local capa to extract static capabilities from a MISP attachment.",
    "module-type": ["expansion"],
    "logo": "",
    "requirements": ["capa CLI available on the module server"],
    "features": (
        "Analyzes supported PE and ELF files locally. Set MISP_CAPA_BINARY to an absolute executable path or install "
        "capa on the module server PATH. Results retain the attachment SHA-256 and up to 100 rule matches with "
        "reported ATT&CK and MBC context. MISP objects inherit source observation dates."
    ),
    "references": ["https://github.com/mandiant/capa/blob/master/doc/usage.md"],
    "input": "One Base64-encoded PE or ELF attachment, up to 10 MiB.",
    "output": "A file object and linked annotation with capa capability observations.",
}


class CapaError(ValueError):
    pass


def _sample(attribute):
    encoded = attribute.get("data")
    if not isinstance(encoded, str) or not encoded.strip() or len(encoded) > MAX_BYTES * 2:
        raise CapaError("Provide a nonempty Base64 attachment of at most 10 MiB.")
    data = base64.b64decode("".join(encoded.split()), validate=True)
    if not data or len(data) > MAX_BYTES:
        raise CapaError("Provide a nonempty Base64 attachment of at most 10 MiB.")
    if not data.startswith((b"MZ", b"\x7fELF")):
        raise CapaError("capa Attachment Analysis accepts PE and ELF attachments.")
    return data


def _run(data):
    executable = os.environ.get("MISP_CAPA_BINARY") or shutil.which("capa")
    if not executable or not Path(executable).is_absolute() or not os.access(executable, os.X_OK):
        raise CapaError("Install capa on the module server or set MISP_CAPA_BINARY to its absolute executable path.")
    with tempfile.TemporaryDirectory(prefix="misp-capa-") as directory, tempfile.TemporaryFile() as output:
        sample = Path(directory) / "sample.bin"
        sample.write_bytes(data)
        result = subprocess.run(
            [executable, "--json", str(sample)], stdout=output, stderr=subprocess.DEVNULL, timeout=45, check=False
        )
        if result.returncode:
            raise CapaError(f"capa could not analyze the attachment (exit code {result.returncode}).")
        if output.tell() > MAX_REPORT_BYTES:
            raise CapaError("The capa report exceeds the 8 MiB result limit.")
        output.seek(0)
        return json.load(output)


def _summary(report, digest):
    if (
        not isinstance(report, dict)
        or not isinstance(report.get("meta"), dict)
        or not isinstance(report.get("rules"), dict)
    ):
        raise CapaError("capa returned an invalid result document.")
    metadata = report["meta"]
    sample = metadata.get("sample")
    if not isinstance(sample, dict) or not isinstance(sample.get("sha256"), str) or sample["sha256"].lower() != digest:
        raise CapaError("The capa report does not match the attachment SHA-256.")
    context = {"matches_available": len(report["rules"]), "capabilities": []}
    if isinstance(metadata.get("version"), str):
        context["capa_version"] = metadata["version"]
    for name in sorted(report["rules"])[:MAX_RULES]:
        row = report["rules"][name]
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("meta"), dict)
            or not isinstance(row.get("matches"), list)
        ):
            raise CapaError("capa returned an invalid rule match.")
        meta = row["meta"]
        entry = {k: meta[k] for k in ("namespace", "att&ck", "mbc", "scopes") if k in meta}
        context["capabilities"].append({"name": name, "match_count": len(row["matches"]), **entry})
    return context


def _expand(event, attribute, digest, summary):
    file = MISPObject("file")
    file.add_attribute("filename", value=attribute["value"], to_ids=False)
    file.add_attribute("sha256", value=digest, to_ids=False)
    file.add_reference(attribute["uuid"], "related-to")
    context = MISPObject("annotation")
    context.comment = "Static capability matches reported by capa"
    context.add_attribute("text", value=json.dumps(summary, sort_keys=True), to_ids=False, disable_correlation=True)
    context.add_reference(file.uuid, "describes")
    context.add_reference(attribute["uuid"], "describes")
    for obj in (file, context):
        set_observation_window(obj, attribute.get("first_seen"), attribute.get("last_seen"))
        event.add_object(obj)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if (
            not isinstance(attribute, dict)
            or not check_input_attribute(attribute)
            or attribute["type"] != "attachment"
            or not isinstance(attribute["value"], str)
        ):
            raise CapaError("An attachment attribute with a UUID and filename is required.")
        data = _sample(attribute)
        digest = hashlib.sha256(data).hexdigest()
        summary = _summary(_run(data), digest)
        event = MISPEvent()
        event.add_attribute(**{k: v for k, v in attribute.items() if k != "data"})
        _expand(event, attribute, digest, summary)
        result = json.loads(event.to_json())
        result["Attribute"][0]["data"] = attribute["data"]
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except CapaError as exc:
        return {"error": str(exc)}
    except subprocess.TimeoutExpired:
        return {"error": "capa attachment analysis timed out."}
    except (ValueError, KeyError, TypeError, OSError):
        return {"error": "Invalid capa request, attachment or result document."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=[])
