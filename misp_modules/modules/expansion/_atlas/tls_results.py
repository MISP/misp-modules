"""Summarize the results of a RIPE Atlas TLS certificate measurement (type sslcert)."""

import statistics
from collections import Counter

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

RTT_DECIMALS = 3

# A network that intercepts TLS may forge a certificate per connection, so
# the number of certificates described in the event is bounded. Every result
# stays in the raw JSON.
MAX_CERTIFICATES = 10
MAX_ERRORS = 20

# TLS alert descriptions, from the IANA TLS Alert registry.
ALERTS = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    22: "record_overflow",
    40: "handshake_failure",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    100: "no_renegotiation",
    110: "unsupported_extension",
    112: "unrecognized_name",
    120: "no_application_protocol",
}


def _hex(digest):
    return digest.hex()


def _common_name(name):
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(values[0].value) if values else None


def describe_certificate(pem):
    """Return the fields of a PEM certificate used in the x509 object.

    The results are read with cryptography instead of sagan: sagan gives no
    serial number, and its has_expired answers the opposite of its name.
    """
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    dns_names, addresses = [], []
    try:
        alternative = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        dns_names = sorted(set(alternative.get_values_for_type(x509.DNSName)))
        addresses = sorted({str(address) for address in alternative.get_values_for_type(x509.IPAddress)})
    except (x509.ExtensionNotFound, ValueError):
        pass
    try:
        constraints = certificate.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        is_ca = bool(constraints.ca)
    except (x509.ExtensionNotFound, ValueError):
        is_ca = False
    return {
        "sha256": _hex(certificate.fingerprint(hashes.SHA256())),
        "sha1": _hex(certificate.fingerprint(hashes.SHA1())),  # nosec B303 - fingerprint for lookups only
        "md5": _hex(certificate.fingerprint(hashes.MD5())),  # nosec B303 - fingerprint for lookups only
        "serial_number": format(certificate.serial_number, "x"),
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "common_name": _common_name(certificate.subject),
        "not_before": certificate.not_valid_before_utc,
        "not_after": certificate.not_valid_after_utc,
        "dns_names": dns_names,
        "ip_addresses": addresses,
        "is_ca": is_ca,
        # Same subject and issuer; the signature itself is not verified.
        "self_signed": certificate.subject == certificate.issuer,
        "pem": pem.strip(),
    }


def _error_label(raw):
    """Name a result that carries no certificate."""
    alert = raw.get("alert")
    if isinstance(alert, dict):
        # Old firmware misspells the key.
        code = alert.get("description", alert.get("decription"))
        return f"TLS alert {ALERTS.get(code, code)}"
    error = raw.get("err") or raw.get("error")
    if isinstance(error, dict):
        error = ", ".join(f"{key}: {value}" for key, value in sorted(error.items()))
    return str(error) if error else "no certificate"


def _counts(counter, limit):
    return [f"{label}: {count}" for label, count in counter.most_common(limit)]


def summarize_tls(raw_results, metadata=None):
    """Summarize a TLS certificate measurement across all probes.

    Only the first certificate of each chain is described, the one the server
    presents for itself: the rest belong to certificate authorities and are
    shared by unrelated sites.
    """
    seen = Counter()
    certificates = {}
    errors = Counter()
    observed_ips = set()
    connect_times = []
    reached = 0

    for raw in raw_results:
        if raw.get("dst_addr"):
            observed_ips.add(raw["dst_addr"])
        chain = raw.get("cert")
        described = None
        if isinstance(chain, list) and chain:
            try:
                described = describe_certificate(chain[0])
            except (ValueError, TypeError, AttributeError):
                errors["unreadable certificate"] += 1
                continue
        if described is None:
            errors[_error_label(raw)] += 1
            continue
        reached += 1
        seen[described["sha256"]] += 1
        certificates.setdefault(described["sha256"], described)
        if isinstance(raw.get("ttc"), (int, float)):
            connect_times.append(raw["ttc"])

    most_seen = [fingerprint for fingerprint, _ in seen.most_common(MAX_CERTIFICATES)]
    anomalies = []
    if len(seen) > 1:
        anomalies.append(f"Probes got {len(seen)} different certificates")

    summary = {
        "results_received": len(raw_results),
        "probes_reached_target": reached,
        "observed_ips": sorted(observed_ips),
        "tls_certificates": [
            f"{certificates[fingerprint]['common_name'] or certificates[fingerprint]['subject'] or 'no subject'}"
            f" (sha256 {fingerprint}): {seen[fingerprint]}"
            for fingerprint in most_seen
        ],
        "tls_errors": _counts(errors, MAX_ERRORS),
        "tls_anomalies": anomalies,
        "certificates": [certificates[fingerprint] for fingerprint in most_seen],
    }
    if connect_times:
        summary["rtt_min"] = round(min(connect_times), RTT_DECIMALS)
        summary["rtt_median"] = round(statistics.median(connect_times), RTT_DECIMALS)
        summary["rtt_max"] = round(max(connect_times), RTT_DECIMALS)
    return summary
