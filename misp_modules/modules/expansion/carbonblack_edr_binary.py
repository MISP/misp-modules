from misp_modules.lib import carbonblack as cb

moduleconfig = cb.EDR.config
mispattributes = {
    "topics": ["Endpoint security", "File and media analysis"],
    "input": ["md5"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Carbon Black EDR Binary",
    "description": "Retrieve on-premises Carbon Black EDR binary metadata by MD5.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Carbon Black EDR API access"],
    "features": (
        "Checks the returned MD5 and extracts the first observed basename and original size into a file "
        "object. Only the summary endpoint is read. No executable is downloaded."
    ),
    "references": [
        "https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/",
        "https://developer.carbonblack.com/reference/enterprise-response/authentication/",
    ],
    "input": "md5",
    "output": "Linked MISP objects (file) or an annotation for an empty search.",
}


def _lookup(client, kind, value):
    row = client.request(f"/api/v1/binary/{value.upper()}/summary")
    cb.require_match(cb.normalize(kind, row["md5"]), value)
    paths = row.get("observed_filename") or []
    if not isinstance(paths, list):
        raise ValueError
    name = cb.basename(paths[0] if paths else row.get("original_filename"))
    size = row.get("orig_mod_len")
    if size is not None and not str(size).isdecimal():
        raise ValueError
    fields = [("md5", value), ("filename", name), ("size-in-bytes", size)]
    yield cb.make_object("file", fields, (row.get("server_added_timestamp"), None))


def handler(q=False):
    return cb.expand(q, mispattributes["input"], cb.EDR, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
