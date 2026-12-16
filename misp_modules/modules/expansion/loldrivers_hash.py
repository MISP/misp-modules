"""Look up exact file hashes in an operator-provided LOLDrivers catalog."""

import json
import os
import re
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from uuid import UUID

from pymisp import MISPObject

mispattributes = {
    "topics": ["Endpoint security", "Malware and file reputation", "Vulnerabilities and advisories"],
    "input": ["sha256", "file"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1",
    "author": "MISP Project",
    "name": "LOLDrivers Hash Lookup",
    "description": "Look up a driver SHA-256 in a local copy of the LOLDrivers catalog.",
    "module-type": ["expansion"],
    "requirements": ["A local copy of https://www.loldrivers.io/api/drivers.json"],
    "references": ["https://www.loldrivers.io/"],
    "features": (
        "Set LOLDRIVERS_CATALOG_PATH on the module server to the downloaded drivers.json. "
        "Replace the file atomically to refresh the index. Lookups run entirely offline."
    ),
    "input": "A SHA-256 attribute or a file object containing a SHA-256.",
    "output": "Linked annotations with the exact hash, published driver names, classification and catalog record URL.",
}

SHA256 = re.compile(r"[a-fA-F0-9]{64}")


def source_hashes(request):
    if not isinstance(request, dict):
        raise ValueError("Expected a MISP request object.")
    if "object" in request:
        source = request["object"]
        if not isinstance(source, dict) or source.get("name") != "file":
            raise ValueError("Expected a file object.")
        attributes = source.get("Attribute")
        if not isinstance(attributes, list):
            raise ValueError("Expected attributes on the file object.")
        values = [a.get("value") for a in attributes if isinstance(a, dict) and a.get("object_relation") == "sha256"]
    else:
        source = request.get("attribute")
        if not isinstance(source, dict) or source.get("type") != "sha256":
            raise ValueError("Expected a SHA-256 attribute.")
        values = [source.get("value")]
    if not values or not all(isinstance(value, str) and SHA256.fullmatch(value) for value in values):
        raise ValueError("A full 64-character hexadecimal SHA-256 is required.")
    return str(UUID(str(source.get("uuid")))), sorted({value.lower() for value in values})


@lru_cache(maxsize=1)
def catalog_index(path, revision):
    # The file revision is part of the cache key so replacing the snapshot refreshes the index.
    with path.open(encoding="utf-8") as catalog:
        records = json.load(catalog)
    if not isinstance(records, list) or not records:
        raise ValueError("Expected a list of LOLDrivers records.")
    index = defaultdict(dict)
    for record in records:
        if record.get("DetectionScope") == "context-only":
            continue
        record_id = str(UUID(record["Id"]))
        category = record["Category"]
        samples = record["KnownVulnerableSamples"]
        if not isinstance(category, str) or not category.strip() or not isinstance(samples, list):
            raise ValueError("Invalid LOLDrivers record.")
        for sample in samples:
            if sample.get("DetectionScope") == "context-only":
                continue
            digest = sample.get("SHA256")
            if not digest:
                continue  # Some catalog samples publish only other hash algorithms.
            if not SHA256.fullmatch(digest):
                raise ValueError("Invalid catalog SHA-256.")
            evidence = sample.get("ResearchEvidence") or {}
            names = [evidence.get(k) or sample.get(k) for k in ("Filename", "OriginalFilename")]
            match = index[digest.lower()].setdefault(
                record_id,
                {
                    "classification": category,
                    "driver_names": record.get("Tags") or [],
                    "sample_names": [],
                },
            )
            for name in names:
                if name and name not in match["sample_names"]:
                    match["sample_names"].append(name)
    return index


def handler(q=False):
    if q is False:
        return False
    try:
        source_uuid, digests = source_hashes(json.loads(q))
    except (ValueError, TypeError) as exc:
        return {"error": f"Invalid lookup request: {exc}"}

    location = os.environ.get("LOLDRIVERS_CATALOG_PATH")
    if not location:
        return {"error": "Set LOLDRIVERS_CATALOG_PATH to a local copy of the LOLDrivers drivers.json."}
    try:
        path = Path(location)
        stat = path.stat()
        index = catalog_index(path, (stat.st_dev, stat.st_ino, stat.st_ctime_ns, stat.st_size))
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {"error": "Unable to load the LOLDrivers catalog. Check the file, permissions and JSON format."}

    objects = []
    for digest in digests:
        for record_id, match in index.get(digest, {}).items():
            annotation = MISPObject("annotation", standalone=False)
            annotation.comment = "LOLDrivers exact SHA-256 match"
            annotation.add_attribute("text", value=json.dumps({"sha256": digest, **match}, indent=2), to_ids=False)
            annotation.add_attribute("ref", value=f"https://www.loldrivers.io/drivers/{record_id}/", to_ids=False)
            annotation.add_reference(source_uuid, "describes")
            objects.append(json.loads(annotation.to_json()))
    return {"results": {"Object": objects}}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=[])
