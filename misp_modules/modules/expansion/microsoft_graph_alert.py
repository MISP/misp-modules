import re
from urllib.parse import urlsplit

from misp_modules.lib import microsoft_graph as graph
from misp_modules.lib.microsoft_graph_defender import alert_report

moduleconfig = graph.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents"],
    "input": ["text"],
    "format": "misp_standard",
    "objects": [
        "edr-report",
        "device",
        "file",
        "process",
        "ip-port",
        "domain-ip",
        "url",
        "user-account",
        "registry-key",
        "email",
    ],
    "output": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Microsoft Graph Defender Alert",
    "description": "Retrieve a Defender alert and its evidence by Graph alert ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Microsoft Graph SecurityAlert.Read.All"],
    "features": (
        "Run the expansion on a text attribute containing the Graph alert ID from alerts_v2. The ID can come from an"
        " incident’s linked edr-report. The result links the alert to up to 100 evidence entries. Supported evidence"
        " covers devices, files, processes, IPs, DNS, URLs, accounts, mailboxes, messages and registry keys or values."
    ),
    "references": [
        graph.DOCS + "security-alert-get?view=graph-rest-1.0",
        graph.DOCS + "resources/security-alertevidence?view=graph-rest-1.0",
    ],
    "input": "text",
    "output": (
        "Linked MISP objects using the following templates: edr-report, device, file, process, ip-port, domain-ip, url,"
        " user-account, registry-key, email."
    ),
}


MAX_EVIDENCE = 100


def _device(row):
    name = graph.text(row.get("hostName")) or graph.text(row.get("deviceDnsName")) or graph.text(row.get("mdeDeviceId"))
    if not name:
        return
    fields = [
        ("name", name),
        ("dns-name", row.get("deviceDnsName")),
        ("OS", row.get("osPlatform")),
        ("version", row.get("version")),
        ("status", row.get("healthStatus")),
    ]
    for item in row.get("ipInterfaces") or []:
        if ip := graph.address(item):
            fields.append(("ip-address", ip))
    return "device", fields


def _file(row):
    details = graph.child(row, "fileDetails")
    fields = [("filename", details.get("fileName")), ("path", details.get("filePath"))]
    for algorithm, length in (("sha1", 40), ("sha256", 64)):
        digest = graph.text(details.get(algorithm))
        if len(digest) == length and re.fullmatch(r"[a-fA-F0-9]+", digest):
            fields.append((algorithm, digest.lower()))
    size = details.get("fileSize")
    if type(size) is int and size >= 0:
        fields.append(("size-in-bytes", size))
    return "file", fields


def _process(row):
    fields = [
        ("image", graph.child(row, "imageFile").get("fileName")),
        ("pid", row.get("processId")),
        ("command-line", row.get("processCommandLine")),
    ]
    if not any(graph.text(value) or type(value) is int for _, value in fields):
        return
    fields.extend(
        [
            ("parent-pid", row.get("parentProcessId")),
            ("parent-image", graph.child(row, "parentProcessImageFile").get("fileName")),
        ]
    )
    if stamp := graph.date(row.get("processCreationDateTime")):
        fields.append(("creation-time", stamp.isoformat()))
    return "process", fields


def _account(row):
    user = graph.child(row, "userAccount")
    name = (
        graph.text(user.get("userPrincipalName")) or graph.text(user.get("accountName")) or graph.text(row.get("upn"))
    )
    uid = graph.text(user.get("azureAdUserId")) or graph.text(user.get("userSid"))
    if name or uid:
        return "user-account", [("username", name), ("user-id", uid), ("display-name", user.get("displayName"))]
    if email := graph.text(row.get("primaryAddress")):
        return "user-account", [("username", email), ("email", email)]


def _mapping(kind, row):
    if kind == "deviceEvidence":
        return _device(row)
    if kind == "fileEvidence":
        return _file(row)
    if kind == "processEvidence":
        return _process(row)
    if kind in ("userEvidence", "mailboxEvidence"):
        return _account(row)
    if kind == "ipEvidence" and (ip := graph.address(row.get("ipAddress"))):
        return "ip-port", [("ip", ip), ("country-code", row.get("countryLetterCode"))]
    if kind == "dnsEvidence" and (name := graph.text(row.get("domainName"))):
        fields = [("domain", graph.hostname(name))]
        for item in row.get("ipAddresses") or []:
            if isinstance(item, dict) and (ip := graph.address(item.get("ipAddress"))):
                fields.append(("ip", ip))
        return "domain-ip", fields
    if kind == "urlEvidence":
        value = graph.text(row.get("url"))
        parts = urlsplit(value)
        if parts.scheme in ("http", "https") and parts.hostname:
            return "url", [("url", value)]
    if kind in ("registryKeyEvidence", "registryValueEvidence") and graph.text(row.get("registryKey")):
        return "registry-key", [
            ("key", row["registryKey"]),
            ("hive", row.get("registryHive")),
            ("name", row.get("registryValueName")),
            ("data", row.get("registryValue")),
            ("data-type", row.get("registryValueType")),
        ]
    if kind == "analyzedMessageEvidence":
        sender = graph.child(row, "p2Sender").get("emailAddress") or graph.child(row, "p1Sender").get("emailAddress")
        return "email", [
            ("from", sender),
            ("to", row.get("recipientEmailAddress")),
            ("subject", row.get("subject")),
            ("message-id", row.get("internetMessageId")),
        ]


def _evidence(row):
    kind = graph.text(row.get("@odata.type")).split(".")[-1]
    try:
        mapping = _mapping(kind, row)
    except (ValueError, TypeError):
        return
    if not mapping:
        return
    template, fields = mapping
    if not any(graph.text(value) or type(value) is int for _, value in fields):
        return
    obj = graph.make_object(template, row, fields, f"Defender {kind}")
    if verdict := graph.text(row.get("verdict")):
        obj.comment += f" | Verdict: {verdict}"
    return obj


def _lookup(client, kind, value, source):
    row = client.entity("alerts_v2", value)
    alert = alert_report(row)
    alert.add_reference(source, "related-to")
    evidence = graph.records(row.get("evidence") or [])
    objects = []
    for item in evidence[:MAX_EVIDENCE]:
        if obj := _evidence(item):
            alert.add_reference(obj.uuid, "includes")
            objects.append(obj)
    if len(objects) < len(evidence):
        alert.comment += f" | Mapped {len(objects)} of {len(evidence)} evidence entries"
    yield alert
    yield from objects


def handler(q=False):
    return graph.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
