"""atlas_ping — launch a one-off RIPE Atlas ping measurement."""

from ._atlas.config import launcher_settings
from ._atlas.launcher import handle_launch

MEASUREMENT_TYPE = "ping"

misperrors = {"error": "Error"}

mispattributes = {
    "topics": ["Network infrastructure"],
    "input": ["ip-src", "ip-dst", "hostname", "domain", "domain|ip"],
    "output": [],
    "objects": ["ripe-atlas-measurement"],
    "analyst_data": False,
    "format": "misp_standard",
}

moduleinfo = {
    "version": "0.1",
    "author": "Guillermo Pereyra, LACNIC CSIRT",
    "description": (
        "Launch a one-off ping measurement on RIPE Atlas towards an IP address or a name, to see how the"
        " target answers from several vantage points. Running this module sends real traffic from RIPE Atlas"
        " probes to the target and spends credits."
    ),
    "module-type": ["expansion"],
    "data-source": "external",
    "name": "RIPE Atlas Ping",
    "logo": "",
    "requirements": [
        "A RIPE Atlas API key allowed to schedule measurements and to read non-public results.",
        "RIPE Atlas credits: a one-off ping result costs 6 credits per probe.",
    ],
    "features": (
        "Creates a one-off ping measurement and returns a ripe-atlas-measurement object holding the"
        ' measurement id, tagged ripe-atlas:status="launched". The results are collected afterwards by the'
        " atlas_collect module, which adds a separate ripe-atlas-result object. A target given as a name is"
        " resolved by each probe and measured over both IPv4 and IPv6, which creates two measurements and"
        " therefore two objects. For a domain|ip attribute the address is measured; run the module on the domain"
        " attribute to measure where the name resolves from each probe. Measurements are private unless the"
        " allow_public setting says otherwise."
    ),
    "references": [
        "https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/creating-measurements/",
        "https://atlas.ripe.net/docs/apis/rest-api-manual/credits/",
    ],
    "input": "An IP address, a hostname, a domain, or a domain|ip attribute.",
    "output": "One ripe-atlas-measurement object per measurement created, referencing the input attribute.",
}

moduleconfig = launcher_settings(MEASUREMENT_TYPE)


def handler(q=False):
    return handle_launch(q, MEASUREMENT_TYPE, mispattributes["input"])


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
