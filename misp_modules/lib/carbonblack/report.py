from misp_modules.lib.carbonblack import identifier, make_object
from misp_modules.lib.carbonblack.process import process_objects


def report_objects(product, record_id, host_id, hostname, details, row, times):
    fields = [("product", product), ("id", identifier(record_id)), ("endpoint-id", host_id), ("hostname", hostname)]
    comments = []
    for key, value in details.items():
        if value is not None and value != "":
            if type(value) not in (str, int, float):
                raise ValueError
            comments.append(f"{key} = {value}")
    fields.append(("comment", ", ".join(comments)))
    report = make_object("edr-report", fields, times)
    yield from process_objects(row, times, report)
    yield report
