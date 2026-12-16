from ipaddress import ip_address

from misp_modules.lib import sophos

moduleconfig = sophos.CONFIG
mispattributes = {
    "topics": ["Audit logs"],
    "input": ["ip-src", "ip-dst", "email", "email-src", "email-dst", "target-email"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "ip-port", "user-account", "user-action"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sophos Audit Events",
    "description": "Find Sophos audit activity by origin IP or actor email.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Sophos tenant service principal"],
    "features": "Filters the global Audit Events API over the past seven days.",
    "references": ["https://developer.sophos.com/audit-events/"],
    "input": "ip-src, ip-dst, email, email-src, email-dst, target-email",
    "output": "Returns user-action objects linked to available user-account and ip-port objects.",
}


def _lookup(tenant, kind, value):
    by_ip = kind in ("ip-src", "ip-dst")
    filters = {"originIpAddress" if by_ip else "modifiedBy": value}
    for row in tenant.pages("/audit/v1/audit-events", startDate=sophos.utc_days_ago(7), **filters):
        when = row["occurredAt"]
        actor = row.get("modifiedBy")
        origin = row.get("originIpAddress")
        if by_ip:
            if not origin or str(ip_address(origin)) != value:
                continue
        elif not actor or actor.casefold() != value.casefold():
            continue
        details = [
            ("action", row.get("description") or row.get("itemType") or "Unknown"),
            ("description", row.get("itemModified")),
        ]
        action = sophos.make_object("user-action", details, when, when, f"Sophos audit {row['id']}")
        if actor:
            fields = [("username", actor), ("user-id", row.get("modifierAccountId"))]
            if "@" in actor:
                fields.append(("email", actor))
            account = sophos.make_object("user-account", fields, when, when)
            account.add_reference(action.uuid, "performed")
            yield account
        if origin:
            network = sophos.make_object("ip-port", [("ip-src", str(ip_address(origin)))], when, when)
            action.add_reference(network.uuid, "originates-from")
            yield network
        yield action


def handler(q=False):
    return sophos.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
