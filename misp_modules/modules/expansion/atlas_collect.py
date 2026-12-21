"""atlas_collect — collect the results of a RIPE Atlas measurement."""

from ._atlas.collector import handle_collect
from ._atlas.config import SETTING_DESCRIPTIONS

misperrors = {"error": "Error"}

mispattributes = {
    "topics": ["Certificates and keys", "DNS and passive DNS", "Network infrastructure"],
    "input": ["ripe-atlas-measurement"],
    "output": [],
    "objects": ["ripe-atlas-result", "dns-record", "x509"],
    "analyst_data": False,
    "format": "misp_standard",
}

moduleinfo = {
    "version": "0.1",
    "author": "Guillermo Pereyra, LACNIC CSIRT",
    "description": (
        "Collect the results of a RIPE Atlas measurement described by a ripe-atlas-measurement object, either"
        " launched from MISP by the RIPE Atlas launcher modules or created elsewhere. Collecting only reads"
        " from RIPE Atlas and spends no credits."
    ),
    "module-type": ["expansion"],
    "data-source": "external",
    "name": "RIPE Atlas Collect",
    "logo": "",
    "requirements": [
        "A RIPE Atlas API key allowed to read non-public results.",
        "ripe.atlas.sagan, dnspython and cryptography, to parse the results.",
    ],
    "features": (
        "Reads the msm-id of the enriched object, fetches the measurement status and results, and returns a new"
        " ripe-atlas-result object with the probes scheduled and reached, the IP addresses the probes measured, an RTT"
        ' summary and the raw results as an attachment. Its msm-id is tagged ripe-atlas:status="collected", "partial"'
        ' or "failed", and the object references the measurement with a derived-from relationship. For DNS measurements'
        " the result object also counts the response codes and the Extended DNS Errors (RFC 8914) of the resolvers, and"
        " a dns-record object holds every distinct record the probes got. For TLS certificate measurements (RIPE Atlas"
        " type sslcert) it counts the certificates the servers presented and the reasons probes got none, and an x509"
        " object describes each distinct certificate, without its chain. The enriched object is left untouched, so"
        " every collection adds its own result object. Ping, DNS and TLS certificate measurements are supported for"
        " now."
    ),
    "references": [
        "https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/",
        "https://ripe-atlas-sagan.readthedocs.io/",
    ],
    "input": "A ripe-atlas-measurement object.",
    "output": (
        "A ripe-atlas-result object referencing the enriched measurement object, plus a dns-record object"
        " for DNS measurements and x509 objects for TLS certificate measurements."
    ),
}

moduleconfig = {"api_key": SETTING_DESCRIPTIONS["api_key_collect"]}


def handler(q=False):
    return handle_collect(q)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
