"""Configuration shared by the RIPE Atlas expansion modules.

MISP passes enrichment settings as plain strings taken from the server
settings (``Plugin.Enrichment_<module>_<key>``), so every value is parsed
and validated here instead of in each module.
"""

# Probe selection types accepted by POST /api/v2/measurements/.
# The REST manual lists different sets on different pages: the probes array
# page lists area, country, prefix, asn, probes and msm, while the
# measurement creation page uses region. Both spellings are accepted.
PROBE_SOURCE_TYPES = ("area", "country", "countries", "region", "prefix", "asn", "probes", "msm")

# The administrator has to copy this value, exactly, into the module
# settings before any measurement can be launched.
OPSEC_ACK_VALUE = "I understand that the target will see traffic from RIPE Atlas probes"

DEFAULT_PROBES_REQUESTED = 5
# Worldwide by default: the probes are spread across all RIPE Atlas areas.
DEFAULT_PROBE_SOURCE_TYPE = "area"
DEFAULT_PROBE_SOURCE_VALUE = "WW"
DEFAULT_MAX_CREDITS = 100
# DNS and TLS certificate results cost 20 credits each: two measurements of 5 probes
# (A and AAAA, or IPv4 and IPv6) are 200.
DNS_DEFAULT_MAX_CREDITS = 200
TLS_DEFAULT_MAX_CREDITS = 200

DEFAULT_TLS_PORT = 443

# DNS query types the launcher accepts, one measurement per type.
DNS_QUERY_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT")
DEFAULT_DNS_QUERY_TYPES = ("A", "AAAA")


def _max_credits_description(default):
    return (
        "Optional. Most credits one run may spend, as a whole number (default: "
        f"{default}). The module estimates the worst case (cost per result x probes x measurements) and refuses to"
        " launch above this limit."
    )


# Descriptions shown next to each setting in MISP (Plugin settings > Enrichment).
# MISP shows "Value not set." for an empty optional setting, so every
# description says whether the setting is optional and what an empty value means.
SETTING_DESCRIPTIONS = {
    "api_key": (
        "Required. RIPE Atlas API key, created at atlas.ripe.net under API keys. The launchers need the permissions"
        " to schedule a new measurement and to get results from a non-public measurement."
    ),
    "api_key_collect": (
        "Required. RIPE Atlas API key, created at atlas.ripe.net under API keys, with the permission to get results"
        " from a non-public measurement. Collecting spends no credits."
    ),
    "opsec_ack": (
        "Required. Launching a measurement sends traffic from RIPE Atlas probes to the target, which can see it, and"
        f" spends credits. To acknowledge that, set this to exactly: {OPSEC_ACK_VALUE}"
    ),
    "probes_requested": (
        f"Optional. Number of probes per measurement, a whole number (default: {DEFAULT_PROBES_REQUESTED})."
    ),
    "probe_source_type": (
        "Optional. Where the probes come from: area, country, region, prefix, asn, probes or msm (default:"
        f" {DEFAULT_PROBE_SOURCE_TYPE}). Any type other than the default needs probe_source_value."
    ),
    "probe_source_value": (
        "Optional. Value for probe_source_type, such as WW, West, North-Central, South-Central, North-East or"
        " South-East for area, a country code such as UY for country, an ASN such as 28000 for asn, or"
        " comma-separated probe ids for probes (default: WW, probes from the whole world, when the type is area)."
    ),
    "max_credits_ping": _max_credits_description(DEFAULT_MAX_CREDITS),
    "max_credits_dns": _max_credits_description(DNS_DEFAULT_MAX_CREDITS),
    "max_credits_sslcert": _max_credits_description(TLS_DEFAULT_MAX_CREDITS),
    "allow_public": (
        "Optional. true to create public measurements, which anyone can see on RIPE Atlas, or false to keep them"
        " private (default: false). A private measurement can be made public later, never the other way round."
    ),
    "query_types": (
        "Optional. DNS query types to measure, comma-separated, one measurement per type and address family: "
        + ", ".join(DNS_QUERY_TYPES)
        + f" (default: {','.join(DEFAULT_DNS_QUERY_TYPES)})."
    ),
    "port": f"Optional. TCP port the probes connect to, from 1 to 65535 (default: {DEFAULT_TLS_PORT}).",
}


def launcher_settings(measurement_type, extra=()):
    """Return the moduleconfig of a launcher: setting names and their descriptions."""
    names = ["api_key", "opsec_ack", *extra, "probes_requested", "probe_source_type", "probe_source_value"]
    settings = {name: SETTING_DESCRIPTIONS[name] for name in names}
    settings["max_credits"] = SETTING_DESCRIPTIONS[f"max_credits_{measurement_type}"]
    settings["allow_public"] = SETTING_DESCRIPTIONS["allow_public"]
    return settings


_TRUE_VALUES = ("true", "yes", "on", "1")
_FALSE_VALUES = ("false", "no", "off", "0", "")


class AtlasConfigError(Exception):
    """Raised when the module configuration is missing or invalid."""


def _read_string(config, key):
    value = config.get(key)
    if value is None:
        return ""
    return str(value).strip()


def _read_bool(config, key, default):
    value = _read_string(config, key)
    if not value:
        return default
    if value.lower() in _TRUE_VALUES:
        return True
    if value.lower() in _FALSE_VALUES:
        return False
    raise AtlasConfigError(f"Setting '{key}' must be a boolean, got '{value}'.")


def _read_positive_int(config, key, default):
    value = _read_string(config, key)
    if not value:
        return default
    try:
        number = int(value)
    except ValueError:
        raise AtlasConfigError(f"Setting '{key}' must be a whole number, got '{value}'.") from None
    if number < 1:
        raise AtlasConfigError(f"Setting '{key}' must be greater than zero, got {number}.")
    return number


def read_api_key(module_config):
    """Return the API key of a module, the only setting the collector needs."""
    api_key = _read_string(module_config or {}, "api_key")
    if not api_key:
        raise AtlasConfigError("The RIPE Atlas API key is missing.")
    return api_key


def _read_query_types(config):
    value = _read_string(config, "query_types")
    if not value:
        return list(DEFAULT_DNS_QUERY_TYPES)
    query_types = []
    for query_type in value.replace(" ", "").upper().split(","):
        if query_type not in DNS_QUERY_TYPES:
            supported = ", ".join(DNS_QUERY_TYPES)
            raise AtlasConfigError(f"Setting 'query_types' accepts: {supported}. Got '{query_type}'.")
        if query_type not in query_types:
            query_types.append(query_type)
    return query_types


class AtlasConfig:
    """Validated view of the ``moduleconfig`` of a launcher module."""

    def __init__(self, module_config, default_max_credits=DEFAULT_MAX_CREDITS):
        config = module_config or {}

        self.api_key = read_api_key(config)

        acknowledgement = _read_string(config, "opsec_ack")
        if acknowledgement != OPSEC_ACK_VALUE:
            raise AtlasConfigError(
                "This module launches real measurements: the target sees traffic coming from RIPE Atlas"
                " probes and every result is charged in credits. To acknowledge that, set the 'opsec_ack'"
                f" setting of this module to exactly: {OPSEC_ACK_VALUE}"
            )

        self.probes_requested = _read_positive_int(config, "probes_requested", DEFAULT_PROBES_REQUESTED)
        self.max_credits = _read_positive_int(config, "max_credits", default_max_credits)

        self.probe_source_type = _read_string(config, "probe_source_type") or DEFAULT_PROBE_SOURCE_TYPE
        if self.probe_source_type not in PROBE_SOURCE_TYPES:
            supported = ", ".join(PROBE_SOURCE_TYPES)
            raise AtlasConfigError(
                f"Setting 'probe_source_type' must be one of: {supported}. Got '{self.probe_source_type}'."
            )

        self.probe_source_value = _read_string(config, "probe_source_value")
        if not self.probe_source_value:
            if self.probe_source_type != DEFAULT_PROBE_SOURCE_TYPE:
                raise AtlasConfigError(
                    f"Setting 'probe_source_value' is required when 'probe_source_type' is '{self.probe_source_type}'."
                )
            self.probe_source_value = DEFAULT_PROBE_SOURCE_VALUE

        # Measurements are private unless the administrator opts in. A
        # measurement can be made public afterwards, never the other way round.
        self.is_public = _read_bool(config, "allow_public", False)

        # Only the TLS launcher uses it.
        self.port = _read_positive_int(config, "port", DEFAULT_TLS_PORT)
        if self.port > 65535:
            raise AtlasConfigError(f"Setting 'port' must be a TCP port, got {self.port}.")

        # Only the DNS launcher uses it: one measurement per query type.
        self.query_types = _read_query_types(config)

    def address_families(self, target_family):
        """Return the address families to measure for a target.

        A target given as an IP address is measured in its own family. A
        target given as a name is measured in both.
        """
        if target_family in (4, 6):
            return [target_family]
        return [4, 6]
