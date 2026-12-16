from misp_modules.lib import ksc

moduleconfig = ksc.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "software"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Kaspersky Security Center Software",
    "description": "Look up a software inventory entry by exact application display name.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "KSC 15.1 Administration Server with read access"],
    "features": (
        "Reads InvSrvViewName and returns the publisher and version of each match. Use the name attribute of a MISP"
        " software object."
    ),
    "references": [
        "https://support.kaspersky.com/ksc/15.1/211453",
        "https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00149.html",
    ],
    "input": "text",
    "output": "Returns software objects.",
}


def _lookup(client, kind, value):
    selection = ["wstrDisplayName", "wstrDisplayVersion", "wstrPublisher", "tmFirstAppear"]
    for row in client.view("InvSrvViewName", f"(wstrDisplayName={ksc.quoted(value)})", selection):
        if row["wstrDisplayName"].casefold() != value.casefold():
            continue
        fields = [
            ("name", row["wstrDisplayName"]),
            ("version", row.get("wstrDisplayVersion")),
            ("vendor", row.get("wstrPublisher")),
        ]
        yield ksc.make_object("software", fields, row.get("tmFirstAppear"), comment="KSC software inventory")


def handler(q=False):
    return ksc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
