from misp_modules.lib import carbonblack as cb
from misp_modules.lib.carbonblack.process import hashes
from misp_modules.lib.carbonblack.report import report_objects

moduleconfig = cb.Cloud.config
mispattributes = {
    "topics": ["Digital forensics", "Endpoint security"],
    "input": ["md5", "sha256"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "file", "process"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Carbon Black Cloud Observation",
    "description": "Find the oldest Carbon Black Cloud observation for an executable hash.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Carbon Black Cloud API access"],
    "features": (
        "Queries the observation detail API by process hash and verifies the returned digest. Links the "
        "observation ID, type and device to process and file metadata where available."
    ),
    "references": [
        "https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/observations-api/",
        "https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/",
    ],
    "input": "md5, sha256",
    "output": "Linked MISP objects (edr-report, process, file) or an annotation for an empty search.",
}


def _lookup(client, kind, value):
    for row in client.details("observations", {"process_hash": value}):
        cb.require_match(hashes(row).get(kind), value)
        yield from report_objects(
            "Carbon Black Cloud",
            row["observation_id"],
            row.get("device_id"),
            row.get("device_name"),
            {"Observation": row.get("observation_type")},
            row,
            (row.get("device_timestamp"),) * 2,
        )


def handler(q=False):
    return cb.expand(q, mispattributes["input"], cb.Cloud, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
