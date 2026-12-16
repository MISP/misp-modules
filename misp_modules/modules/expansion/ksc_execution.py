from misp_modules.lib import ksc

moduleconfig = ksc.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["md5", "sha256", "filename"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Kaspersky Security Center Execution",
    "description": "Find endpoint execution history for a file hash or exact filename in KSC.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "KSC 15.1 Administration Server with read access"],
    "features": (
        "Reads ACHostExeFilesSrvViewName and links each file instance to its device. Results include the file path and"
        " launch count when reported."
    ),
    "references": [
        "https://support.kaspersky.com/ksc/15.1/211453",
        "https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00153.html",
    ],
    "input": "md5, sha256, filename",
    "output": "Returns file and device objects.",
}


def _lookup(client, kind, value):
    selection = ["HOST_DISPLAY_NAME", "HOST_NAME", "FIRST_START_TIME", "LAST_START_TIME", "LAUNCH_COUNT"]
    for row, fields in ksc.matching_files(client, "ACHostExeFilesSrvViewName", kind, value, selection):
        first, last = row.get("FIRST_START_TIME"), row.get("LAST_START_TIME")
        fields.append(("fullpath", row.get("FILE_PATH")))
        if row.get("LAUNCH_COUNT") is not None:
            fields.append(("text", f"KSC launch count: {row['LAUNCH_COUNT']}"))
        file = ksc.make_object("file", fields, first, last, "KSC file instance")
        if row.get("HOST_DISPLAY_NAME") or row.get("HOST_NAME"):
            device = ksc.make_object(
                "device", [("name", row.get("HOST_DISPLAY_NAME")), ("alias", row.get("HOST_NAME"))], first, last
            )
            file.add_reference(device.uuid, "observed-on")
            yield device
        yield file


def handler(q=False):
    return ksc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
