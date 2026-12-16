from misp_modules.lib import ksc

moduleconfig = ksc.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["filename", "counter"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file", "av-signature", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Kaspersky Security Center Quarantine",
    "description": "Look up KSC quarantine metadata by exact filename or numeric item ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "KSC 15.1 Administration Server with read access"],
    "features": (
        "Queries the Quarantine view for file metadata, the associated endpoint and the reported signature. The module"
        " never requests file contents."
    ),
    "references": [
        "https://support.kaspersky.com/ksc/15.1/211453",
        "https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00157.html",
    ],
    "input": "filename, counter",
    "output": "Returns file, av-signature and device objects.",
}


def _lookup(client, kind, value):
    key = "nId" if kind == "counter" else "szFileTitle"
    target = value if kind == "counter" else ksc.quoted(value)
    fields = [
        "nId",
        "szFileTitle",
        "ObjName",
        "QBObjSize",
        "QBStoreTime",
        "VirusName",
        "strListProductDisplayName",
        "strHostDisplayName",
        "strHostName",
    ]
    for row in client.view("Quarantine", f"({key}={target})", fields):
        if row.get(key) is None or str(row[key]).casefold() != value.casefold():
            continue
        when = row.get("QBStoreTime")
        attrs = [("filename", row.get("szFileTitle")), ("size-in-bytes", row.get("QBObjSize"))]
        if row.get("ObjName") and row["ObjName"] != row.get("szFileTitle"):
            attrs.append(("text", row["ObjName"]))
        if not row.get("szFileTitle") and row.get("QBObjSize") is None:
            raise ksc.KSCError("KSC quarantine entry has no file name or size.")
        file = ksc.make_object("file", attrs, when, when, f"KSC quarantine item {row['nId']}")
        if row.get("VirusName"):
            product = row.get("strListProductDisplayName") or "Kaspersky Security Center"
            signature = ksc.make_object(
                "av-signature", [("signature", row["VirusName"]), ("software", product)], when, when
            )
            file.add_reference(signature.uuid, "detected-by")
            yield signature
        if row.get("strHostDisplayName") or row.get("strHostName"):
            device = ksc.make_object(
                "device", [("name", row.get("strHostDisplayName")), ("alias", row.get("strHostName"))], when, when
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
