from misp_modules.lib import eset_connect as eset

moduleconfig = eset.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file", "software"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "ESET Connect Executable",
    "description": "Look up an ESET Inspect executable by UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "ESET Connect API read access"],
    "features": (
        "Returns the filename, hashes, size and blocking state and links the file to its application, version and"
        " developer."
    ),
    "references": [
        "https://help.eset.com/protect_cloud/en-US/eset_connect.html",
        "https://help.eset.com/eset_connect/en-US/application_management_v1_executables_executableUuid_get.html",
    ],
    "input": "uuid",
    "output": "Returns file and software objects.",
}


def _lookup(client, kind, value):
    row = client.detail("/v1/executables", "executable", value)
    fields = [
        ("filename", row.get("displayName")),
        ("size-in-bytes", row.get("fileSize")),
        ("md5", row.get("hashMd5")),
        ("sha1", row.get("hashSha1")),
        ("sha256", row.get("hashSha2256")),
    ]
    if isinstance(row.get("isBlocked"), bool):
        fields.append(("state", "blocked" if row["isBlocked"] else "not blocked"))
    times = eset.window(row, row.get("firstOccurTime"), row.get("lastExecuteTime"))
    binary = eset.make_object("file", fields, times)
    yield binary
    if row.get("applicationDisplayName"):
        software = eset.make_object(
            "software",
            [
                ("name", row["applicationDisplayName"]),
                ("version", row.get("applicationVersionName")),
                ("vendor", row.get("developerDisplayName")),
            ],
        )
        software.add_reference(binary.uuid, "includes")
        yield software
    grid = row.get("liveGridFindings")
    if grid:
        text = "ESET LiveGrid"
        if grid.get("reputation") is not None:
            text += f" reputation {grid['reputation']}"
        note = eset.make_object("annotation", [("text", text)], eset.window(grid, grid.get("firstOccurTime")))
        note.add_reference(binary.uuid, "describes")
        yield note


def handler(q=False):
    return eset.expand(q, mispattributes["input"], "application-management", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
