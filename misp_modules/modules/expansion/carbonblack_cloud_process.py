import re

from misp_modules.lib import carbonblack as cb
from misp_modules.lib.carbonblack.process import process_objects

moduleconfig = cb.Cloud.config
mispattributes = {
    "topics": ["Digital forensics", "Endpoint security"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file", "process"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Carbon Black Cloud Process",
    "description": "Retrieve a Carbon Black Cloud process by its process GUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Carbon Black Cloud API access"],
    "features": (
        "Uses an Enterprise EDR process detail job to link process and parent identifiers to executable "
        "hashes. Omits command lines, user accounts and directory paths."
    ),
    "references": [
        "https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-api-processes/",
        "https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/",
    ],
    "input": "text",
    "output": "Linked MISP objects (process, file) or an annotation for an empty search.",
}


def _lookup(client, kind, value):
    if not re.fullmatch(re.escape(client.org) + r"(?:-[0-9A-Fa-f]{8}){3}-[0-9A-Fa-f]{15,16}", value):
        raise cb.CarbonBlackError("Supply a process GUID for the configured Carbon Black Cloud organization.")
    for row in client.details("processes", {"process_guids": [value], "limited": False}):
        cb.require_match(row["process_guid"], value)
        yield from process_objects(row, (row.get("process_start_time"), row.get("device_timestamp")))


def handler(q=False):
    return cb.expand(q, mispattributes["input"], cb.Cloud, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
