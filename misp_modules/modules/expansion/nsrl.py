import json
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from pymisp import MISPEvent, MISPObject

from . import check_input_attribute

REFERENCE = (
    "https://www.nist.gov/itl/csd/secure-systems-and-applications/"
    "national-software-reference-library-nsrl/nsrl-download-0"
)
SCHEMA = "https://s3.amazonaws.com/rds.nsrl.nist.gov/RDS/RDSv3_Docs/RDSv3.pdf"
FIELDS = ("sha256", "sha1", "md5", "file_name", "file_size", "package_id")
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
mispattributes = {"input": ["filename", *HASH_LENGTHS], "format": "misp_standard"}
moduleconfig = ["max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "NIST NSRL Lookup",
    "description": "Look up file names and hashes in a local NIST NSRL Reference Data Set.",
    "module-type": ["expansion", "hover"],
    "requirements": ["pymisp", "NIST RDSv3 SQLite database"],
    "features": (
        "Queries the administrator-installed SQLite database in read-only mode. Supports filename and MD5, SHA-1 "
        "and SHA-256 lookup in the published minimal and full RDSv3 schemas."
    ),
    "references": [REFERENCE, SCHEMA],
    "input": "A filename, MD5, SHA-1 or SHA-256 attribute.",
    "output": "Linked file objects with stored hashes, file name, size and NSRL package ID.",
}


class NsrlError(ValueError):
    pass


def _lookup(kind, value, limit):
    configured = os.environ.get("MISP_NSRL_DB")
    if not configured or not (db := Path(configured)).is_absolute() or not db.is_file():
        raise NsrlError("Set MISP_NSRL_DB to the absolute path of an extracted RDSv3 SQLite file.")
    # Only the constant column names below enter the SQL text. Filename matches
    # are case-insensitive exact strings, including SQLite wildcard characters.
    if kind == "filename":
        predicate, params = "file_name = ? COLLATE NOCASE", (value,)
    else:
        predicate, params = f"{kind} IN (?, ?)", (value.upper(), value.lower())
    deadline = time.monotonic() + 5
    with closing(sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True, timeout=1)) as connection:
        connection.set_progress_handler(lambda: int(time.monotonic() >= deadline), 8192)
        return connection.execute(
            f"SELECT {', '.join(FIELDS)} FROM FILE WHERE {predicate} LIMIT ?",
            (*params, limit),
        ).fetchall()


def _add_file(event, attribute, row):
    filename, size, package = row[3:]
    obj = MISPObject("file")
    obj.comment = "NIST NSRL reference file"
    if isinstance(filename, str) and filename:
        obj.add_attribute("filename", value=filename, to_ids=False)
    for relation, value in zip(FIELDS[:3], row[:3]):
        if isinstance(value, str) and re.fullmatch(rf"[0-9A-Fa-f]{{{HASH_LENGTHS[relation]}}}", value):
            obj.add_attribute(relation, value=value.lower(), to_ids=False)
    if type(size) is int and size >= 0:
        obj.add_attribute("size-in-bytes", value=size, to_ids=False)
    if type(package) is int and package >= 0:
        obj.add_attribute("text", value=f"NIST NSRL package ID {package}", to_ids=False, disable_correlation=True)
    obj.add_reference(attribute["uuid"], "related-to")
    event.add_object(obj)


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
        ):
            raise NsrlError("A supported attribute with a UUID is required.")
        kind, value = attribute["type"], attribute["value"]
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 1024
            or any(ord(char) < 32 for char in value)
        ):
            raise NsrlError("A valid filename or file hash is required.")
        if kind != "filename" and not re.fullmatch(rf"[0-9A-Fa-f]{{{HASH_LENGTHS[kind]}}}", value):
            raise NsrlError(f"Invalid {kind.upper()} hash.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise NsrlError("The config must be a JSON object.")
        limit = config.get("max_results")
        if limit in ("", None):
            limit = 25
        if not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100:
            raise NsrlError("max_results must be an integer from 1 to 100.")
        rows = _lookup(kind, value, int(limit))
        event = MISPEvent()
        event.add_attribute(**attribute)
        for row in rows:
            _add_file(event, attribute, row)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except NsrlError as exc:
        return {"error": str(exc)}
    except sqlite3.Error as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
            return {"error": "The NSRL query exceeded its time budget. Use a matching index or a smaller RDS database."}
        return {"error": "The NSRL database could not be queried. Check the RDSv3 schema and file permissions."}
    except (OSError, KeyError, TypeError, ValueError):
        return {"error": "Invalid NSRL lookup request or configuration."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
