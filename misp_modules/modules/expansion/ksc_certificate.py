from misp_modules.lib import ksc

moduleconfig = ksc.CONFIG
mispattributes = {
    "topics": ["Certificates and keys", "Endpoint security"],
    "input": ["x509-fingerprint-sha1", "x509-fingerprint-sha256"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "x509"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Kaspersky Security Center Certificate",
    "description": "Look up a signing certificate in the KSC Application Control inventory by thumbprint.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "KSC 15.1 Administration Server with read access"],
    "features": (
        "Matches the exact binary thumbprint stored in ACExeFileCertificatesSrvViewName and returns the issuer,"
        " subject, serial number and validity dates."
    ),
    "references": [
        "https://support.kaspersky.com/ksc/15.1/211453",
        "https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00156.html",
    ],
    "input": "x509-fingerprint-sha1, x509-fingerprint-sha256",
    "output": "Returns x509 objects.",
}


def _lookup(client, kind, value):
    selection = ["CERT_THUMBPRINT", "CERT_ISSUER", "CERT_SUBJECT", "CERT_SERIAL", "CERT_VALIDFROM", "CERT_VALIDTO"]
    for row in client.view("ACExeFileCertificatesSrvViewName", f"(CERT_THUMBPRINT=0x{value})", selection):
        if row.get("CERT_THUMBPRINT") != value:
            continue
        fields = [
            (kind, value),
            ("issuer", row.get("CERT_ISSUER")),
            ("subject", row.get("CERT_SUBJECT")),
            ("serial-number", row.get("CERT_SERIAL")),
            ("validity-not-before", row.get("CERT_VALIDFROM")),
            ("validity-not-after", row.get("CERT_VALIDTO")),
        ]
        yield ksc.make_object("x509", fields, comment="KSC Application Control signing certificate")


def handler(q=False):
    return ksc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
