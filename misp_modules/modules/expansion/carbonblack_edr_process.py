from misp_modules.lib import carbonblack as cb
from misp_modules.lib.carbonblack.process import process_objects

moduleconfig = cb.EDR.config
mispattributes = {
    "topics": ["Digital forensics", "Endpoint security"],
    "input": ["uuid", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file", "process"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Carbon Black EDR Process",
    "description": "Retrieve an on-premises Carbon Black EDR process by its internal process ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Carbon Black EDR API access"],
    "features": (
        "Reads the aggregate summary across process segments. Returns process identifiers, parent context "
        "and executable hashes without command lines or directory paths."
    ),
    "references": [
        "https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/",
        "https://developer.carbonblack.com/reference/enterprise-response/authentication/",
    ],
    "input": "uuid, text",
    "output": "Linked MISP objects (process, file) or an annotation for an empty search.",
}


def _lookup(client, kind, value):
    if kind == "text":
        value = cb.number(value) if value.isdecimal() else cb.normalize("uuid", value)
    data = client.request(f"/api/v2/process/{value}/0")
    row = data.get("process", data)
    cb.require_match(str(row["id"]).lower(), value)
    yield from process_objects(dict(row, process_id=value), (row.get("start"), row.get("last_update")))


def handler(q=False):
    return cb.expand(q, mispattributes["input"], cb.EDR, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
