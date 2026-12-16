from misp_modules.lib import eset_connect as eset

moduleconfig = eset.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "ESET Connect Blocked Executable",
    "description": "Look up a blocked executable by UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "ESET Connect API read access"],
    "features": "Reads the block record, hashes and application name. It never changes a blocking scope.",
    "references": [
        "https://help.eset.com/protect_cloud/en-US/eset_connect.html",
        "https://help.eset.com/eset_connect/en-US/application_control_v1_blocked-executables_executableUuid_get.html",
    ],
    "input": "uuid",
    "output": "Returns file objects.",
}


def _lookup(client, kind, value):
    row = client.detail("/v1/blocked-executables", "executable", value)
    hashes = row.get("hash") or {}
    fields = [("filename", row.get("displayName")), ("state", "blocked"), ("text", row.get("applicationDisplayName"))]
    fields.extend((key, hashes.get(key)) for key in ("md5", "sha1", "sha256"))
    grid = row.get("liveGridFindings") or {}
    times = eset.window(row, *eset.window(grid, grid.get("firstOccurTime")))
    yield eset.make_object("file", fields, times, "ESET Application Control. LiveGrid sightings are global.")


def handler(q=False):
    return eset.expand(q, mispattributes["input"], "application-control", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
