import ntpath
import re

from misp_modules.lib import gravityzone as gz

moduleconfig = gz.CONFIG
mispattributes = {
    "topics": ["Endpoint security", "Malware and file reputation"],
    "input": ["sha256", "filename", "ip-src", "ip-dst", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["file", "device", "av-signature", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Bitdefender GravityZone Computer Quarantine",
    "description": "Look up files quarantined by GravityZone on computers and virtual machines.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "GravityZone Control Center API read access"],
    "features": (
        "Search by SHA-256, filename without a directory, endpoint IP or exact threat name as text. The module checks"
        " partial API matches locally and links files to endpoint devices and detection signatures. It ignores"
        " malformed SHA-256 values."
    ),
    "references": [
        "https://www.bitdefender.com/business/support/en/77209-125277-public-api.html",
        "https://www.bitdefender.com/business/support/en/77209-140256-getquarantineitemslist.html",
    ],
    "input": "sha256, filename, ip-src, ip-dst, text",
    "output": "Linked MISP objects (file, device, av-signature).",
}


def _lookup(client, kind, value):
    if "*" in value:
        raise gz.GravityZoneError("Supply an exact filename or threat name.")
    key = {"sha256": "fileSha256", "filename": "filePath", "ip-src": "ip", "ip-dst": "ip", "text": "threatName"}[kind]
    if kind == "filename" and ntpath.basename(value) != value:
        raise gz.GravityZoneError("Enter a filename without its directory.")
    filters = {key: "*" + value if kind == "filename" else value}
    for row in client.pages("v1.0/jsonrpc/quarantine/computers", "getQuarantineItemsList", filters=filters):
        details = row["details"]
        path = details.get("filePath") or ""
        filename = ntpath.basename(path)
        # Some published examples put a 32-character value in fileSha256.
        digest = details.get("fileSha256") or ""
        sha256 = digest.lower() if re.fullmatch("[a-fA-F0-9]{64}", digest) else None
        address = gz.normalize("ip-src", row["endpointIP"]) if row.get("endpointIP") else None
        threat = row.get("threatName")
        actual = {"filePath": filename, "fileSha256": sha256, "ip": address, "threatName": threat}[key]
        if not actual or actual.casefold() != value.casefold():
            continue
        date = row.get("quarantinedOn")
        times = gz.window(row, date, date)
        comment = f"GravityZone computer quarantine {row['id']}"
        if path or sha256:
            file = gz.make_object(
                "file",
                [("filename", filename), ("fullpath", path), ("sha256", sha256)],
                gz.window(details, *times),
                comment,
            )
        else:
            file = gz.make_object("annotation", [("text", comment)], times)
        if row.get("endpointName") or row.get("endpointId"):
            device = gz.make_object(
                "device",
                [("name", row.get("endpointName")), ("alias", row.get("endpointId")), ("ip-address", address)],
                times,
                comment,
            )
            file.add_reference(device.uuid, "observed-on")
            yield device
        if threat:
            signature = gz.make_object(
                "av-signature", [("software", "Bitdefender"), ("signature", threat)], times, comment
            )
            signature.add_reference(file.uuid, "detects")
            yield signature
        yield file


def handler(q=False):
    return gz.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
