"""Map allowlisted Chronicle entity and UDM fields to existing MISP templates."""

from misp_modules.lib import google_chronicle as gc


def indicator(kind, value, times, comment):
    try:
        value = gc.normalize(kind, value)
    except ValueError:
        return None
    if kind in gc.HASHES:
        template, relation = "file", kind
    else:
        template, relation = {
            "domain": ("domain-ip", "domain"),
            "hostname": ("device", "name"),
            "ip-src": ("ip-port", "ip"),
            "email-src": ("email", "from"),
            "url": ("url", "url"),
        }[kind]
    return gc.obj(template, [(relation, value)], times, comment)


def noun_objects(noun, times, comment):
    asset = noun.get("asset") or {}
    domain = noun.get("domain") or {}
    file = noun.get("file") or {}
    user = noun.get("user") or {}

    def window(part):
        dates = gc.seen(part)
        return dates if any(dates) else times

    for kind, raw, part in (
        ("hostname", noun.get("hostname") or asset.get("hostname"), asset),
        ("domain", domain.get("name"), domain),
        ("url", noun.get("url"), {}),
        ("email-src", noun.get("email"), user),
    ):
        if raw:
            item = indicator(kind, raw, window(part), comment)
            if item:
                yield item
    asset_ips = asset.get("ip") or []
    addresses = (noun.get("ip") or []) + asset_ips
    for address in dict.fromkeys(addresses):
        item = indicator("ip-src", address, window(asset) if address in asset_ips else times, comment)
        if item:
            yield item
    hashes = []
    for kind in gc.HASHES:
        if file.get(kind):
            try:
                hashes.append((kind, gc.normalize(kind, file[kind])))
            except ValueError:
                continue
    if hashes:
        yield gc.obj("file", hashes, window(file), comment)
    if user.get("userid"):
        yield gc.obj("user-account", [("username", user["userid"])], window(user), comment)
    for email in user.get("emailAddresses") or []:
        item = indicator("email-src", email, window(user), comment)
        if item:
            yield item


def entity_objects(row):
    metric = row.get("metric") or {}
    metadata = row.get("metadata") or {}
    noun = row.get("entity") or {}
    times = gc.seen(metric, row, noun, metadata)
    context = "Chronicle entity"
    if row.get("name"):
        context += " " + row["name"].rsplit("/", 1)[-1]
    details = gc.summary(metadata, "entityType", "productName", "vendorName")
    if metric.get("totalEvents") is not None:
        details += "\n" + gc.summary(metric, "totalEvents")
    if details:
        context += "\n" + details.strip()
    items = list(noun_objects(noun, times, context))
    if items:
        yield from items
    elif details or row.get("name"):
        yield gc.obj("annotation", [("text", context)], times)
