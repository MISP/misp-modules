"""ESET Connect v3 indicator fields shared by individual and incident lookups."""

from misp_modules.lib import eset_connect as eset

FULL = "INDICATOR_VIEW_FULL"


def _intelligence(indicator):
    # Each intelligence source has its own observation window, independent of the event.
    times = eset.window(indicator)
    context = [indicator.get(k) for k in ("provider", "name", "description")]
    context.append((indicator.get("email") or {}).get("address"))
    text = "\n".join(item for item in context if item)
    if indicator.get("ip"):
        return eset.make_object(
            "ip-port", [("ip", indicator["ip"]), ("dst-port", indicator.get("port")), ("text", text)], times
        )
    return eset.make_object("annotation", [("text", text or indicator.get("type") or "ESET threat indicator")], times)


def _observables(row, times):
    file = row.get("file") or {}
    hashes = file.get("hash") or {}
    fields = [("filename", file.get("name")), ("fullpath", file.get("path")), ("size-in-bytes", file.get("size"))]
    fields.extend((key, hashes.get(key)) for key in ("md5", "sha1", "sha256"))
    if any(v is not None and v != "" for _, v in fields):
        yield eset.make_object("file", fields, eset.window(file, *times))
    url = row.get("url") or {}
    full = url.get("full") or url.get("original")
    if not url.get("password") and eset.observable_url(full):
        yield eset.make_object("url", [("url", full)], eset.window(url, *times))
    for side, direction in (("source", "src"), ("destination", "dst")):
        endpoint = row.get(side) or {}
        if endpoint.get("ip") or endpoint.get("domain"):
            yield eset.make_object(
                "ip-port",
                [
                    (f"ip-{direction}", endpoint.get("ip")),
                    (f"{direction}-port", endpoint.get("port")),
                    ("domain", endpoint.get("domain")),
                ],
                eset.window(endpoint, *times),
            )
    threat = row.get("threat") or {}
    if threat.get("indicator"):
        yield _intelligence(threat["indicator"])
    for enrichment in threat.get("enrichments") or []:
        if enrichment.get("indicator"):
            yield _intelligence(enrichment["indicator"])


def objects(row):
    times = eset.window(row, row.get("@timestamp"), row.get("@timestamp"))
    host = row.get("host") or {}
    event = row.get("event") or {}
    rule = row.get("rule") or {}
    summary = [rule.get("name"), event.get("action"), event.get("reason")]
    report = eset.make_object(
        "edr-report",
        [
            ("id", row["uuid"]),
            ("product", "ESET Connect"),
            ("endpoint-id", host.get("id")),
            ("hostname", host.get("hostname") or host.get("name")),
            ("comment", "\n".join(value for value in summary if value)),
        ],
        times,
    )
    yield report
    for observable in _observables(row, times):
        observable.add_reference(report.uuid, "related-to")
        yield observable
