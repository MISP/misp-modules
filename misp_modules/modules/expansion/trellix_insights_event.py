from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG + ["insights_scope"]
mispattributes = {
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


def _lookup(client, kind, value):
    if kind == "uuid":
        filters = {"filter[campaign_id][eq]": value}
    else:
        filters = {"filter[artefact_type][eq]": kind, "filter[artefact_value][eq]": value}
    for item in client.pages("/insights/v2/events", **filters):
        row = item["attributes"]
        key = "campaign-id" if kind == "uuid" else kind
        if trellix.normalize(kind, row[key]) != value:
            continue
        when = row.get("timestamp")
        times = trellix.window(row, when, when)
        agent = (row.get("customer-details") or {}).get("ma-id")
        fields = [("id", row["exec-uid"]), ("product", "Trellix Insights"), ("endpoint-id", agent)]
        if row.get("campaign-id"):
            fields.append(("comment", f"Campaign {row['campaign-id']}"))
        report = trellix.make_object("edr-report", fields, times)
        if row.get("md5") or row.get("sha256"):
            file = trellix.make_object("file", [("md5", row.get("md5")), ("sha256", row.get("sha256"))], times)
            report.add_reference(file.uuid, "references")
            yield file
        yield report


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], trellix.INSIGHTS, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
