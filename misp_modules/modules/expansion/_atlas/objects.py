"""Build the ripe-atlas-measurement and ripe-atlas-result MISP objects."""

import io
import json
from pathlib import Path

import pymisp
from pymisp import MISPObject

from .client import results_url

OBJECT_NAME = "ripe-atlas-measurement"
RESULT_OBJECT_NAME = "ripe-atlas-result"

# Relationship from a result object to the measurement it was collected from.
# References live on their source object, and the measurement object cannot
# be modified, so the link starts at the result.
RESULT_REFERENCE_RELATIONSHIP = "derived-from"

# Relationship from a result object to the standard objects describing what
# the probes saw: the dns-record of a DNS measurement, the x509 of a TLS one.
OBSERVED_RELATIONSHIP = "observed"

# The ripe-atlas-measurement and ripe-atlas-result templates are proposed to
# MISP/misp-objects. Until PyMISP ships them, the modules use the copies in
# misp_modules/data/ripe-atlas, which must stay identical to misp-objects.
BUNDLED_OBJECTS_PATH = Path(__file__).resolve().parents[3] / "data" / "ripe-atlas"
PYMISP_OBJECTS_PATH = Path(pymisp.__file__).resolve().parent / "data" / "misp-objects" / "objects"


def _template_kwargs(name):
    """Prefer the template shipped with PyMISP, fall back to the bundled copy."""
    if (PYMISP_OBJECTS_PATH / name / "definition.json").is_file():
        return {}
    return {"misp_objects_path_custom": BUNDLED_OBJECTS_PATH}


STATUS_TAG = 'ripe-atlas:status="{status}"'

# The measurement id identifies the object, so it carries the status tag.
# The tag cannot be attached to the object itself: MISP objects do not hold
# tags (PyMISP issue 168), only their attributes do.
STATUS_TAG_RELATION = "msm-id"

# A launched measurement is never tagged again: enrichment modules cannot
# modify existing objects, so each collection creates a ripe-atlas-result
# object carrying its own status instead.
LAUNCHED_STATUS = "launched"

# Relationship between the measurement object and the enriched attribute.
REFERENCE_RELATIONSHIP = "describes"


def build_measurement_object(
    msm_id,
    measurement_type,
    target,
    address_family,
    is_public,
    launch_time,
    probes_requested,
    query_type=None,
    port=None,
    sni=None,
):
    """Return the object describing a measurement that was just launched.

    DNS measurements carry their query type and no address family, which
    does not limit them when the probe resolvers are used. TLS
    measurements carry their port and the name sent as SNI, if any.
    """
    measurement = MISPObject(OBJECT_NAME, standalone=False, **_template_kwargs(OBJECT_NAME))

    identifier = measurement.add_attribute(STATUS_TAG_RELATION, value=str(msm_id))
    identifier.add_tag(STATUS_TAG.format(status=LAUNCHED_STATUS))

    measurement.add_attribute("measurement-type", value=measurement_type)
    measurement.add_attribute("target", value=target)
    if address_family is not None:
        measurement.add_attribute("af", value=str(address_family))
    if query_type:
        measurement.add_attribute("query-type", value=query_type)
    if port is not None:
        measurement.add_attribute("port", value=port)
    if sni:
        measurement.add_attribute("sni", value=sni)
    measurement.add_attribute("is-public", value=is_public)
    measurement.add_attribute("results-url", value=results_url(msm_id))
    measurement.add_attribute("launch-time", value=launch_time)
    measurement.add_attribute("probes-requested", value=probes_requested)

    return measurement


def build_result_object(msm_id, collection_status, measurement_status, collection_time, summary, raw_results):
    """Return the object holding one collection of the results of a measurement.

    ``summary`` comes from the parser of the measurement type. Its RTT values
    are left out when no probe got a reply, and the probes scheduled when the
    API did not report them.
    """
    result = MISPObject(RESULT_OBJECT_NAME, standalone=False, **_template_kwargs(RESULT_OBJECT_NAME))

    identifier = result.add_attribute(STATUS_TAG_RELATION, value=str(msm_id))
    identifier.add_tag(STATUS_TAG.format(status=collection_status))

    result.add_attribute("status", value=measurement_status)
    result.add_attribute("collection-time", value=collection_time)
    if summary.get("probes_scheduled") is not None:
        result.add_attribute("probes-scheduled", value=summary["probes_scheduled"])
    result.add_attribute("results-received", value=summary["results_received"])
    result.add_attribute("probes-reached-target", value=summary["probes_reached_target"])
    for address in summary["observed_ips"]:
        result.add_attribute("observed-ip", value=address)
    for relation in ("rtt-min", "rtt-median", "rtt-max"):
        value = summary.get(relation.replace("-", "_"))
        if value is not None:
            result.add_attribute(relation, value=value)
    if summary.get("responses_received") is not None:
        result.add_attribute("responses-received", value=summary["responses_received"])
    for count in summary.get("response_codes", []):
        result.add_attribute("response-code", value=count)
    for count in summary.get("extended_dns_errors", []):
        result.add_attribute("extended-dns-error", value=count)
    for text in summary.get("extended_dns_error_texts", []):
        result.add_attribute("extended-dns-error-text", value=text)
    for anomaly in summary.get("dns_anomalies", []):
        result.add_attribute("dns-anomaly", value=anomaly)
    for count in summary.get("tls_certificates", []):
        result.add_attribute("tls-certificate", value=count)
    for count in summary.get("tls_errors", []):
        result.add_attribute("tls-error", value=count)
    for anomaly in summary.get("tls_anomalies", []):
        result.add_attribute("tls-anomaly", value=anomaly)

    raw = json.dumps(raw_results).encode()
    result.add_attribute(
        "raw-results",
        value=f"ripe-atlas-{msm_id}-results.json",
        data=io.BytesIO(raw),
    )

    return result


def build_dns_record_object(queried_domain, records):
    """Return a dns-record object with every distinct record the probes got.

    The records are not IDS indicators: they describe what the resolvers
    answered, which may be shared infrastructure.
    """
    record = MISPObject("dns-record", standalone=False)
    record.add_attribute("queried-domain", value=queried_domain, to_ids=False)
    for relation, values in sorted(records.items()):
        for value in values:
            record.add_attribute(relation, value=value, to_ids=False)
    return record


def build_x509_object(certificate):
    """Return an x509 object for a certificate the probes were presented with.

    Nothing in it is an IDS indicator: the certificate may belong to a
    legitimate service, and the analyst decides whether it is the attacker's.
    """
    described = MISPObject("x509", standalone=False)
    for relation, key in (
        ("x509-fingerprint-sha256", "sha256"),
        ("x509-fingerprint-sha1", "sha1"),
        ("x509-fingerprint-md5", "md5"),
        ("serial-number", "serial_number"),
        ("subject", "subject"),
        ("issuer", "issuer"),
        ("validity-not-before", "not_before"),
        ("validity-not-after", "not_after"),
    ):
        if certificate.get(key):
            described.add_attribute(relation, value=certificate[key], to_ids=False)
    for name in certificate["dns_names"]:
        described.add_attribute("dns_names", value=name, to_ids=False)
    for address in certificate["ip_addresses"]:
        described.add_attribute("ip", value=address, to_ids=False)
    described.add_attribute("is_ca", value=certificate["is_ca"], to_ids=False)
    described.add_attribute("self_signed", value=certificate["self_signed"], to_ids=False)
    described.add_attribute("pem", value=certificate["pem"], to_ids=False)
    return described
