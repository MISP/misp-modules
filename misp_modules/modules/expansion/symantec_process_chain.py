from pymisp import MISPObject

from misp_modules.lib import symantec

moduleconfig = symantec.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["sha256"],
    "format": "misp_standard",
    "output": [],
    "objects": ["file", "process", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Symantec Threat Intel Process Chain",
    "description": "Retrieve ranked process lineages from Symantec telemetry for a SHA-256 hash.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Symantec Endpoint Security or CBX Threat Intel read access"],
    "features": (
        "Each lineage keeps its rank. File objects record image hashes and named processes reference their images."
        " Parent and child references preserve the direction of execution relative to the submitted hash."
    ),
    "references": [
        "https://apidocs.securitycloud.symantec.com/#/doc?id=process_chain_api",
        "https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_process_chain",
    ],
    "input": "sha256",
    "output": "Linked MISP objects (file, process, annotation).",
}


def _lineage(node, role, target, rank, queried_hash):
    # SES may give only the parent's hash. CBX supplies a nested parent record.
    if isinstance(node, str):
        node = {"file": node}
    digest = symantec.normalize("sha256", node["file"])
    image = MISPObject("file", strict=True)
    image.comment = f"Symantec process chain #{rank}"
    image.add_attribute("sha256", value=digest, to_ids=False)
    image.add_reference(target, f"{role}-of")
    yield symantec.observe(image, node)

    name = node.get("process_name")
    if name:
        if not isinstance(name, str):
            raise ValueError
        process = MISPObject("process", strict=True)
        process.comment = image.comment
        process.add_attribute("name", value=name, to_ids=False)
        process.add_reference(image.uuid, "executes")
        yield symantec.observe(process, node)

    parent = node.get("parent")
    if parent and not (role == "child" and isinstance(parent, str) and parent.lower() == queried_hash):
        yield from _lineage(parent, "parent", image.uuid, rank, queried_hash)
    if node.get("child"):
        yield from _lineage(node["child"], "child", image.uuid, rank, queried_hash)


def _parse(data, source):
    for rank, record in enumerate(symantec.rows(data, "chain"), start=1):
        for role in ("parent", "child"):
            if record.get(role):
                yield from _lineage(record[role], role, source, rank, data["file"].lower())


def handler(q=False):
    return symantec.expand(q, mispattributes["input"], "processchain", _parse)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
