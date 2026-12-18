"""Launch flow shared by the RIPE Atlas launcher modules."""

import ipaddress
import json
from datetime import datetime, timezone

from pymisp import MISPEvent

from .. import check_input_attribute, checking_error, standard_error_message
from . import config as atlas_config
from . import definitions
from .client import AtlasError, Deadline, create_measurement
from .config import AtlasConfig, AtlasConfigError
from .objects import REFERENCE_RELATIONSHIP, build_measurement_object

REQUIRED_ATTRIBUTE_FIELDS = ("type", "uuid", "value")

DEFAULT_MAX_CREDITS_BY_TYPE = {
    "dns": atlas_config.DNS_DEFAULT_MAX_CREDITS,
    "sslcert": atlas_config.TLS_DEFAULT_MAX_CREDITS,
}


def target_from_attribute(attribute, measurement_type):
    """Return the value to measure and the name to send as SNI, if any.

    A domain|ip attribute records that a name pointed to an address. A DNS
    query can only ask for the name, and a ping can only reach an address,
    so each takes its half; a TLS certificate measurement uses both, asking that
    address for that site. To see where the name resolves from each region,
    run the launcher on the domain attribute instead.
    """
    if attribute["type"] != "domain|ip":
        return attribute["value"], None
    domain, separator, address = attribute["value"].partition("|")
    if not separator or not domain or not address:
        raise definitions.UnsupportedTargetError(f"Malformed domain|ip attribute: {attribute['value']}.")
    try:
        ipaddress.ip_address(address)
    except ValueError:
        # Otherwise a ping or a TLS measurement would treat it as a name.
        raise definitions.UnsupportedTargetError(
            f"Malformed domain|ip attribute: {address} is not an IP address."
        ) from None
    if measurement_type == "dns":
        return domain, None
    if measurement_type == "sslcert":
        return address, domain
    return address, None


def launch(request, measurement_type, supported_attributes, extra_fields=None):
    """Create a one-off measurement and return the objects describing it.

    A target given as a name is measured over IPv4 and IPv6, which creates
    two measurements and therefore two objects, one per measurement id.

    The objects hold only what is known locally. The status of a measurement
    and the number of probes scheduled and reached are read by the collector
    module and stored in a ripe-atlas-result object: right after the POST the
    API has not published them yet, and it does so at a different moment for
    each measurement of the same request.
    """
    deadline = Deadline(request.get("timeout"))
    is_dns = measurement_type == "dns"
    is_tls = measurement_type == "sslcert"
    config = AtlasConfig(
        request.get("config"), DEFAULT_MAX_CREDITS_BY_TYPE.get(measurement_type, atlas_config.DEFAULT_MAX_CREDITS)
    )

    attribute = request.get("attribute")
    if not attribute or not check_input_attribute(attribute, requirements=REQUIRED_ATTRIBUTE_FIELDS):
        raise ValueError(f"{standard_error_message}, {checking_error}.")
    if attribute["type"] not in supported_attributes:
        raise ValueError("Unsupported attribute type.")

    target, sni = target_from_attribute(attribute, measurement_type)
    if is_dns:
        payload = definitions.build_dns_payload(target, config)
    elif is_tls:
        payload = definitions.build_tls_payload(target, sni, config)
    else:
        target_family = definitions.target_address_family(target)
        payload = definitions.build_launch_payload(measurement_type, target, target_family, config, extra_fields)

    definition_count = len(payload["definitions"])
    credits_needed = definitions.estimate_credits(measurement_type, config.probes_requested, definition_count)
    if credits_needed > config.max_credits:
        raise ValueError(
            f"This measurement would cost up to {credits_needed} credits ({definition_count} measurement(s) of"
            f" {config.probes_requested} probes), above the 'max_credits' setting of {config.max_credits}."
        )

    measurement_ids = create_measurement(payload, config.api_key, deadline)
    launch_time = datetime.now(tz=timezone.utc)

    event = MISPEvent()
    event.add_attribute(**attribute)
    for msm_id, definition in zip(measurement_ids, payload["definitions"]):
        measurement = build_measurement_object(
            msm_id,
            measurement_type,
            target,
            None if is_dns else definition["af"],
            config.is_public,
            launch_time,
            config.probes_requested,
            definition.get("query_type"),
            definition.get("port"),
            definition.get("hostname"),
        )
        measurement.add_reference(attribute["uuid"], REFERENCE_RELATIONSHIP)
        event.add_object(measurement)

    # Avoid serialization issue
    event = json.loads(event.to_json())
    return {"results": {"Object": event["Object"], "Attribute": event["Attribute"]}}


def handle_launch(q, measurement_type, supported_attributes, extra_fields=None):
    """Entry point of a launcher module, turning failures into MISP errors."""
    if q is False:
        return False
    try:
        request = json.loads(q)
    except ValueError:
        return {"error": "The request is not valid JSON."}
    try:
        return launch(request, measurement_type, supported_attributes, extra_fields)
    except (AtlasConfigError, AtlasError, definitions.UnsupportedTargetError, ValueError) as exc:
        return {"error": str(exc)}
