from misp_modules.lib import ksc

moduleconfig = ksc.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["md5", "sha256", "filename"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file", "software"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Kaspersky Security Center File",
    "description": "Look up an Application Control file by MD5, SHA-256 or exact filename.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "KSC 15.1 Administration Server with read access"],
    "features": "Reads ACExeFilesSrvViewName and links the file to its product, publisher and version when available.",
    "references": [
        "https://support.kaspersky.com/ksc/15.1/211453",
        "https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00152.html",
    ],
    "input": "md5, sha256, filename",
    "output": "Returns file and software objects.",
}


def _lookup(client, kind, value):
    selection = ["FIRST_APPEAR", "PRODUCT_NAME", "PRODUCT_VERSIONRAW", "ORGANIZATION_NAME"]
    for row, fields in ksc.matching_files(client, "ACExeFilesSrvViewName", kind, value, selection):
        first = row.get("FIRST_APPEAR")
        file = ksc.make_object("file", fields, first, comment="KSC Application Control")
        if row.get("PRODUCT_NAME"):
            product = [
                ("name", row["PRODUCT_NAME"]),
                ("version", row.get("PRODUCT_VERSIONRAW")),
                ("vendor", row.get("ORGANIZATION_NAME")),
            ]
            software = ksc.make_object("software", product, first, comment="Product metadata from the observed file")
            file.add_reference(software.uuid, "part-of")
            yield software
        yield file


def handler(q=False):
    return ksc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
