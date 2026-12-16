from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG + ["insights_scope"]
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["md5", "sha256", "uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix Insights Event",
    "description": "Retrieve Insights executions by file hash or campaign UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": (
        "Fetches up to four pages of 25 events. Links execution IDs and agent IDs to the observed files and omits"
        " tenant and server IDs."
    ),
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "md5, sha256, uuid",
    "output": "Returns edr-report and file objects.",
}


def _event_page(page):
    """Handle the flat Events feed as well as the developer portal's JSON:API schema."""
    if "events" not in page:
        return trellix.jsonapi_page(page)
    offset = (page.get("metadata") or {}).get("nextOffset")
    if type(offset) is int and offset >= 0:
        offset = str(offset)
    return page["events"], None if offset == "end" else offset


def _hashes(row):
    algorithms = ("md5", "sha1", "sha256")
    hashes = {key: trellix.normalize(key, row[key]) for key in algorithms if row.get(key)}
    for ioc in row.get("iocs") or []:
        key = ioc["type"].lower()
        if key in algorithms:
            digest = trellix.normalize(key, ioc["value"])
            if key in hashes and hashes[key] != digest:
                raise trellix.TrellixError("Conflicting file hashes in Trellix event.")
            hashes[key] = digest
    return hashes


def _lookup(client, kind, value):
    if kind == "uuid":
        filters = {"filter[campaign_id][eq]": value}
    else:
        filters = {"filter[artefact_type][eq]": kind, "filter[artefact_value][eq]": value}
    for item in client.pages("/insights/v2/events", unpack=_event_page, **filters):
        row = item.get("attributes", item)
        campaign = row.get("campaign_id") or row.get("campaign-id")
        hashes = _hashes(row)
        if kind == "uuid":
            if not campaign or trellix.normalize("uuid", campaign) != value:
                continue
        elif hashes.get(kind) != value:
            continue
        when = row.get("timestamp")
        times = trellix.window(row, when, when)
        customer = row.get("customer_details") or row.get("customer-details") or {}
        agent = customer.get("ma_id") or customer.get("ma-id")
        execution = row.get("exec_uid") or row["exec-uid"]
        fields = [("id", execution), ("product", "Trellix Insights"), ("endpoint-id", agent)]
        if campaign:
            fields.append(("comment", f"Campaign {campaign}"))
        report = trellix.make_object("edr-report", fields, times)
        if hashes:
            file = trellix.make_object("file", hashes.items(), times)
            report.add_reference(file.uuid, "references")
            yield file
        yield report


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], trellix.INSIGHTS, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
