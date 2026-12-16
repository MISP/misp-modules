from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG + ["insights_scope"]
mispattributes = {
    "topics": ["Malware and file reputation"],
    "input": ["md5", "sha256"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix Insights File",
    "description": "Look up a file by MD5 or SHA-256 in Trellix Insights.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": "Retrieves the available file hashes, size and classification without uploading file contents.",
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "md5, sha256",
    "output": "Returns file objects.",
}


def _lookup(client, kind, value):
    data = client.get("/insights/v2/artefacts/files", hashtype=kind, hashvalue=value)["data"]
    if data is None:
        return
    row = data["attributes"]
    if not isinstance(row, dict):
        raise ValueError
    if not row:
        return
    if row.get(kind) and trellix.normalize(kind, row[kind]) != value:
        raise ValueError
    fields = [(key, value if key == kind else row.get(key)) for key in ("md5", "sha1", "sha256")]
    fields.append(("size-in-bytes", row.get("file-size")))
    for key in ("classification-name", "classification-type"):
        if row.get(key):
            fields.append(("text", f"{key}: {row[key]}"))
    yield trellix.make_object("file", fields, trellix.window(row), "Trellix Insights file")


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], trellix.INSIGHTS, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
