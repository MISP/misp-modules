from misp_modules.lib.carbonblack import basename, make_object, normalize, require_match


def hashes(row):
    values = row.get("process_hash") or []
    if not isinstance(values, list):
        values = [values]
    result = {}
    for value in values + [row.get("process_md5"), row.get("process_sha256")]:
        if not value:
            continue
        kind = {32: "md5", 64: "sha256"}.get(len(value))
        if kind:
            digest = normalize(kind, value)
            require_match(result.setdefault(kind, digest), digest)
    return result


def process_objects(row, times, report=None):
    """Map only process metadata and executable hashes, never command lines or user accounts."""
    name = basename(row.get("process_name"))
    pid = row.get("process_pid")
    if isinstance(pid, list):
        pid = next(iter(pid), None)
    if name or pid is not None:
        fields = [
            ("name", name),
            ("pid", pid),
            ("guid", row.get("process_guid") or row.get("process_id")),
            ("parent-guid", row.get("parent_guid") or row.get("parent_id")),
            ("parent-pid", row.get("parent_pid")),
            ("parent-process-name", basename(row.get("parent_name"))),
        ]
        process = make_object("process", fields, times)
        if report:
            report.add_reference(process.uuid, "describes")
    elif report is None:
        raise ValueError
    else:
        process = None
    if digests := hashes(row):
        file = make_object("file", [("filename", name), *digests.items()], times)
        if process:
            process.add_reference(file.uuid, "executes")
        else:
            report.add_reference(file.uuid, "describes")
        yield file
    if process:
        yield process
