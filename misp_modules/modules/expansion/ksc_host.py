from ipaddress import IPv4Address

from misp_modules.lib import ksc
from misp_modules.lib.observation_times import observation_datetime

moduleconfig = ksc.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["hostname", "ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Kaspersky Security Center Host",
    "description": "Look up a KSC host by exact DNS name, NetBIOS name or IPv4 address.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "KSC 15.1 Administration Server with read access"],
    "features": (
        "Uses HostGroup.FindHosts on the current Administration Server. Returns the device name, KSC identifier, DNS"
        " name, IPv4 address and operating system."
    ),
    "references": [
        "https://support.kaspersky.com/ksc/15.1/211453",
        "https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00011.html",
    ],
    "input": "hostname, ip-src, ip-dst",
    "output": "Returns device objects.",
}


NAMES = ("KLHST_WKS_FQDN", "KLHST_WKS_WINHOSTNAME", "KLHST_WKS_DNSNAME")


def _lookup(client, kind, value):
    if kind == "hostname":
        condition = "(|" + "".join(f"({field}={ksc.quoted(value)})" for field in NAMES) + ")"
    else:
        address = int.from_bytes(IPv4Address(value).packed, "little")
        condition = f"(KLHST_WKS_IP_LONG={address})"
    fields = [
        *NAMES,
        "KLHST_WKS_HOSTNAME",
        "KLHST_WKS_DN",
        "KLHST_WKS_OS_NAME",
        "KLHST_WKS_IP_LONG",
        "KLHST_WKS_LAST_VISIBLE",
        "KLHST_WKS_CEDR_LAST_SEEN",
    ]
    options = {"KLGRP_FIND_FROM_CUR_VS_ONLY": True, "KLGRP_HST_ROWS_COUNT_LIMIT": ksc.LIMIT + 1}
    for row in client.host_group(
        "FindHosts", wstrFilter=condition, vecFieldsToReturn=fields, vecFieldsToOrder=[], pParams=options
    ):
        raw = row.get("KLHST_WKS_IP_LONG")
        ip = str(IPv4Address(raw.to_bytes(4, "little"))) if raw else None
        if kind == "hostname":
            if not any((row.get(field) or "").casefold() == value.casefold() for field in NAMES):
                continue
        elif ip != value:
            continue
        seen = [observation_datetime(row.get(key)) for key in ("KLHST_WKS_LAST_VISIBLE", "KLHST_WKS_CEDR_LAST_SEEN")]
        last = max((date for date in seen if date is not None), default=None)
        name = (
            row.get("KLHST_WKS_DN")
            or row.get("KLHST_WKS_WINHOSTNAME")
            or row.get("KLHST_WKS_FQDN")
            or row.get("KLHST_WKS_DNSNAME")
        )
        attrs = [
            ("name", name),
            ("alias", row.get("KLHST_WKS_HOSTNAME")),
            ("dns-name", row.get("KLHST_WKS_FQDN")),
            ("ip-address", ip),
            ("OS", row.get("KLHST_WKS_OS_NAME")),
        ]
        yield ksc.make_object("device", attrs, last=last, comment="KSC host")


def handler(q=False):
    return ksc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
