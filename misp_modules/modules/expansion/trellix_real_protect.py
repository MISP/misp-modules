from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG
mispattributes = {
    "topics": ["Malware and file reputation"],
    "input": ["md5"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix Real Protect Samples",
    "description": "Find samples associated with a file MD5 in Real Protect.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": (
        "Returns distinct related hashes from up to four pages of 25 samples. Excludes the input hash and uses the API"
        " default lookback."
    ),
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "md5",
    "output": "Returns file objects.",
}


def _lookup(client, kind, value):
    seen = {value}
    for item in client.pages("/realprotect/v2/staticAssociations", samplemd5=value):
        row = item["attributes"]
        digest = trellix.normalize("md5", row["samplemd5"])
        if digest in seen:
            continue
        seen.add(digest)
        yield trellix.make_object(
            "file", [("md5", digest)], trellix.window(row), "Trellix Real Protect static association"
        )


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], "rp.gen.r", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
