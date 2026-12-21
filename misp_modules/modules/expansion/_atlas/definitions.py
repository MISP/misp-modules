"""Build the payload sent to POST /api/v2/measurements/."""

import ipaddress

MEASUREMENT_TYPES = ("ping", "traceroute", "dns", "sslcert")

# Credits charged per delivered result. A one-off result costs twice as much
# as a result of a recurring measurement, and every measurement created by
# these modules is a one-off.
ONE_OFF_CREDITS_PER_RESULT = {
    "ping": 6,
    "traceroute": 60,
    "dns": 20,
    "sslcert": 20,
}

# The address family is part of the description because a target given as a
# name produces one measurement per family, and both of them share the same
# target. Without it the two objects look identical in the MISP event.
DESCRIPTION_TEMPLATE = "MISP enrichment: {measurement_type} to {target} (IPv{address_family})"
DNS_DESCRIPTION_TEMPLATE = "MISP enrichment: DNS {query_type} query for {target}"
TLS_DESCRIPTION_TEMPLATE = "MISP enrichment: TLS certificate of {target} (IPv{address_family})"
TLS_SNI_DESCRIPTION_TEMPLATE = "MISP enrichment: TLS certificate of {sni} at {target}"
TLS_ADDRESS_DESCRIPTION_TEMPLATE = "MISP enrichment: TLS certificate at {target}"

# With the probe resolver the family does not limit how the resolvers are
# reached, but RIPE Atlas requires one in every definition.
DNS_ADDRESS_FAMILY = 4

# EDNS buffer size recommended since DNS Flag Day 2020. A probe sending 512
# (the RIPE Atlas default) gets answers without an EDNS section, and then no
# resolver can report an Extended DNS Error such as Blocked.
DNS_UDP_PAYLOAD_SIZE = 1232


class UnsupportedTargetError(Exception):
    """Raised when RIPE Atlas cannot measure the given target."""


def _check_measurement_type(measurement_type):
    if measurement_type not in MEASUREMENT_TYPES:
        supported = ", ".join(MEASUREMENT_TYPES)
        raise ValueError(f"Unsupported measurement type '{measurement_type}'. Supported types: {supported}.")


def target_address_family(target):
    """Return 4 or 6 if the target is an IP address, None if it is a name.

    Addresses that RIPE Atlas refuses to measure are rejected here, before
    the request is sent.
    """
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return None
    if not address.is_global or address.is_multicast:
        raise UnsupportedTargetError(f"RIPE Atlas does not measure non-public addresses such as {target}.")
    return address.version


def estimate_credits(measurement_type, probes_requested, definition_count=1):
    """Return the worst case cost of a one-off measurement, in credits.

    Only probes that deliver a result are charged, so the real cost can be
    lower than this estimate.
    """
    _check_measurement_type(measurement_type)
    return ONE_OFF_CREDITS_PER_RESULT[measurement_type] * probes_requested * definition_count


def build_definition(measurement_type, target, address_family, is_public, resolve_on_probe, extra_fields=None):
    """Return a single entry of the ``definitions`` list."""
    _check_measurement_type(measurement_type)
    definition = {
        "type": measurement_type,
        "af": address_family,
        "target": target,
        "description": DESCRIPTION_TEMPLATE.format(
            measurement_type=measurement_type,
            target=target,
            address_family=address_family,
        ),
        "is_public": is_public,
        "resolve_on_probe": resolve_on_probe,
    }
    if extra_fields:
        definition.update(extra_fields)
    return definition


def build_dns_payload(target, config):
    """Return the body of a DNS measurement request, asked to the probe resolvers.

    One definition is built per query type, and therefore one measurement.
    """
    try:
        ipaddress.ip_address(target)
    except ValueError:
        pass
    else:
        raise UnsupportedTargetError(f"DNS measurements need a name, not an IP address such as {target}.")
    definitions = [
        {
            "type": "dns",
            "af": DNS_ADDRESS_FAMILY,
            "query_class": "IN",
            "query_type": query_type,
            "query_argument": target,
            "use_probe_resolver": True,
            "set_rd_bit": True,
            "include_abuf": True,
            "udp_payload_size": DNS_UDP_PAYLOAD_SIZE,
            "description": DNS_DESCRIPTION_TEMPLATE.format(query_type=query_type, target=target),
            "is_public": config.is_public,
        }
        for query_type in config.query_types
    ]
    return {
        "definitions": definitions,
        "probes": [build_probe_source(config)],
        "is_oneoff": True,
    }


def build_probe_source(config):
    """Return a single entry of the ``probes`` list."""
    return {
        "requested": config.probes_requested,
        "type": config.probe_source_type,
        "value": config.probe_source_value,
    }


def build_launch_payload(measurement_type, target, target_family, config, extra_fields=None):
    """Return the body of the measurement creation request.

    One definition is built per address family, so a target given as a name
    produces two definitions in a single request, and therefore two
    measurements.
    """
    _check_measurement_type(measurement_type)
    families = config.address_families(target_family)
    resolve_on_probe = target_family is None
    definitions = [
        build_definition(
            measurement_type,
            target,
            family,
            config.is_public,
            resolve_on_probe,
            extra_fields,
        )
        for family in families
    ]
    return {
        "definitions": definitions,
        "probes": [build_probe_source(config)],
        "is_oneoff": True,
    }


def build_tls_payload(target, sni, config):
    """Return the body of a TLS certificate measurement request (RIPE Atlas type sslcert).

    The probe sends a Server Name Indication only when the definition holds a
    hostname, so a name is always sent when there is one:

    - a name is resolved by each probe and asked for itself, over IPv4 and
      IPv6, which creates two measurements;
    - an address with a name (domain|ip) asks that address for that site,
      even when the name no longer points there;
    - an address alone gets the default certificate of the server.
    """
    target_family = target_address_family(target)
    if target_family is None:
        families = config.address_families(None)
        description = TLS_DESCRIPTION_TEMPLATE
        sni = target
    elif sni:
        families = [target_family]
        description = TLS_SNI_DESCRIPTION_TEMPLATE
    else:
        families = [target_family]
        description = TLS_ADDRESS_DESCRIPTION_TEMPLATE
    definitions = []
    for family in families:
        definition = {
            "type": "sslcert",
            "af": family,
            "target": target,
            "port": config.port,
            "description": description.format(target=target, sni=sni, address_family=family),
            "is_public": config.is_public,
            "resolve_on_probe": target_family is None,
        }
        if sni:
            definition["hostname"] = sni
        definitions.append(definition)
    return {
        "definitions": definitions,
        "probes": [build_probe_source(config)],
        "is_oneoff": True,
    }
