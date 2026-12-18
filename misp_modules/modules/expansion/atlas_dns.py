"""atlas_dns — launch one-off RIPE Atlas DNS measurements with the probe resolvers."""

from ._atlas.config import launcher_settings
from ._atlas.launcher import handle_launch

MEASUREMENT_TYPE = "dns"

misperrors = {"error": "Error"}

mispattributes = {
    "topics": ["DNS and passive DNS", "Network infrastructure"],
    "input": ["hostname", "domain", "domain|ip"],
    "output": [],
    "objects": ["ripe-atlas-measurement"],
    "analyst_data": False,
    "format": "misp_standard",
}

moduleinfo = {
    "version": "0.1",
    "author": "Guillermo Pereyra, LACNIC CSIRT",
    "description": (
        "Launch one-off DNS measurements on RIPE Atlas for a name, asked to the resolvers each probe uses, to see"
        " what the name resolves to from several places and whether some resolvers block or filter it. Running"
        " this module spends credits, and the resolvers of the probes query the name."
    ),
    "module-type": ["expansion"],
    "data-source": "external",
    "name": "RIPE Atlas DNS",
    "logo": "",
    "requirements": [
        "A RIPE Atlas API key allowed to schedule measurements and read non-public results.",
    ],
    "features": (
        "Creates one measurement per query type (A and AAAA by default, set with query_types) and returns one"
        ' ripe-atlas-measurement object per measurement, holding its id tagged ripe-atlas:status="launched"'
        " and its query type. The probes ask their own resolvers and send EDNS, so that resolvers can report"
        " Extended DNS Errors such as Blocked. The results are collected afterwards by the atlas_collect module."
        " For a domain|ip attribute the domain is queried. Measurements are private unless the allow_public"
        " setting says otherwise."
    ),
    "references": [
        "https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/",
        "https://www.rfc-editor.org/rfc/rfc8914",
    ],
    "input": "A hostname, domain or domain|ip attribute.",
    "output": "One ripe-atlas-measurement object per query type, referencing the enriched attribute.",
}

moduleconfig = launcher_settings(MEASUREMENT_TYPE, extra=("query_types",))


def handler(q=False):
    return handle_launch(q, MEASUREMENT_TYPE, mispattributes["input"])


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
