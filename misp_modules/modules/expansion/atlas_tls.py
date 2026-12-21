"""atlas_tls — launch a one-off RIPE Atlas TLS certificate measurement."""

from ._atlas.config import launcher_settings
from ._atlas.launcher import handle_launch

# RIPE Atlas still calls this measurement type sslcert.
MEASUREMENT_TYPE = "sslcert"

misperrors = {"error": "Error"}

mispattributes = {
    "topics": ["Certificates and keys", "Network infrastructure"],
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
        "Launch a one-off TLS certificate measurement on RIPE Atlas, to see which TLS certificate a site presents to"
        " probes in several places. Running this module sends real traffic from RIPE Atlas probes to the target"
        " and spends credits."
    ),
    "module-type": ["expansion"],
    "data-source": "external",
    "name": "RIPE Atlas TLS certificate",
    "logo": "",
    "requirements": [
        "A RIPE Atlas API key allowed to schedule measurements and to read non-public results.",
        "RIPE Atlas credits: a one-off TLS certificate result costs 20 credits per probe.",
    ],
    "features": (
        "Creates a one-off TLS certificate measurement (RIPE Atlas type sslcert) and returns a ripe-atlas-measurement"
        ' object holding the measurement id, tagged ripe-atlas:status="launched", with the port and the name sent as'
        " SNI. A name is resolved by each probe and measured over both IPv4 and IPv6, which creates two measurements. A"
        " domain|ip attribute asks that address for that site, even if the name no longer points there. An IP address"
        " alone is asked without SNI and returns the default certificate of the server. The results are collected"
        " afterwards by the atlas_collect module, which describes each certificate in an x509 object. The TLS client of"
        " the probes supports up to TLS 1.2, so a server that only accepts TLS 1.3 fails the handshake. Measurements"
        " are private unless the allow_public setting says otherwise."
    ),
    "references": [
        "https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/creating-measurements/",
        "https://atlas.ripe.net/docs/apis/rest-api-manual/credits/",
    ],
    "input": "An IP address, a hostname, a domain, or a domain|ip attribute.",
    "output": "One ripe-atlas-measurement object per measurement created, referencing the input attribute.",
}

moduleconfig = launcher_settings(MEASUREMENT_TYPE, extra=("port",))


def handler(q=False):
    return handle_launch(q, MEASUREMENT_TYPE, mispattributes["input"])


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
