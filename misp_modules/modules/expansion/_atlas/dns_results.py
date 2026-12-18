"""Summarize the results of a RIPE Atlas DNS measurement."""

import base64
import ipaddress
import statistics
from collections import Counter, defaultdict

import dns.edns
import dns.exception
import dns.message
from ripe.atlas.sagan import Result

RTT_DECIMALS = 3

# Extended DNS Error codes: 0 to 24 from RFC 8914, the rest from the IANA
# registry.
EXTENDED_ERRORS = {
    0: "Other",
    1: "Unsupported DNSKEY Algorithm",
    2: "Unsupported DS Digest Type",
    3: "Stale Answer",
    4: "Forged Answer",
    5: "DNSSEC Indeterminate",
    6: "DNSSEC Bogus",
    7: "Signature Expired",
    8: "Signature Not Yet Valid",
    9: "DNSKEY Missing",
    10: "RRSIGs Missing",
    11: "No Zone Key Bit Set",
    12: "NSEC Missing",
    13: "Cached Error",
    14: "Not Ready",
    15: "Blocked",
    16: "Censored",
    17: "Filtered",
    18: "Prohibited",
    19: "Stale NXDOMAIN Answer",
    20: "Not Authoritative",
    21: "Not Supported",
    22: "No Reachable Authority",
    23: "Network Error",
    24: "Invalid Data",
    25: "Signature Expired before Valid",
    26: "Too Early",
    27: "Unsupported NSEC3 Iterations Value",
    28: "Unable to conform to policy",
    29: "Synthesized",
    30: "Invalid Query Type",
}

# The EXTRA-TEXT of an Extended DNS Error is free text written by whoever
# runs the resolver: keep it short and keep only a bounded number of them.
EXTRA_TEXT_MAX_LENGTH = 200
EXTRA_TEXT_MAX_VALUES = 20

# Answer types kept in the dns-record object: relation and how to read the
# value from the sagan answer.
RECORDS = {
    "A": ("a-record", "address"),
    "AAAA": ("aaaa-record", "address"),
    "CNAME": ("cname-record", "target"),
    "MX": ("mx-record", "mail_exchanger"),
    "NS": ("ns-record", "target"),
    "PTR": ("ptr-record", "target"),
    "SOA": ("soa-record", "mname"),
    "SRV": ("srv-record", "target"),
    "TXT": ("txt-record", "data"),
}
ADDRESS_TYPES = ("A", "AAAA")

# Public resolvers that recurse for everybody and are never authoritative
# for the names they resolve. An authoritative answer coming from one of
# these addresses suggests that something on the path answered in its name.
# The public-dns-v4/v6 warninglists are not used on purpose: they list tens
# of thousands of open resolvers found by scanning, meant to avoid flagging
# them as indicators, while this check is only about the well-known
# anycast services, and two of the addresses below are missing there.
PUBLIC_RESOLVERS = frozenset([
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "9.9.9.9",
    "149.112.112.112",
    "2620:fe::fe",
    "2620:fe::9",
    "208.67.222.222",
    "208.67.220.220",
    "2620:119:35::35",
    "2620:119:53::53",
])

# Response codes that are an answer about the name, as opposed to a failure
# of the resolver. Only these take part in the disagreement check.
ANSWER_CODES = ("NOERROR", "NXDOMAIN")


def _error_label(error):
    """Name a response that carries no DNS answer."""
    if not error:
        return "NO RESPONSE"
    if "timeout" in error:
        return "TIMEOUT"
    return str(next(iter(error))).upper()


def _abuf(response):
    """Return the base64 answer buffer of a response, in any result format."""
    data = response.raw_data or {}
    return data.get("abuf") or (data.get("result") or {}).get("abuf")


def _clean_text(text):
    """Return the EXTRA-TEXT as RIPE Atlas got it, trimmed and bounded.

    RFC 8914: the text is meant for humans, not for automated parsing, and
    may or may not end with a null byte.
    """
    text = (text or "").replace("\x00", "").strip()
    if len(text) > EXTRA_TEXT_MAX_LENGTH:
        text = text[: EXTRA_TEXT_MAX_LENGTH - 3] + "..."
    return text


def extended_errors(abuf):
    """Return the Extended DNS Errors of a raw answer as (label, text) pairs.

    sagan reads the EDNS options but not the content of this one, so the
    answer is decoded again with dnspython.
    """
    try:
        message = dns.message.from_wire(base64.b64decode(abuf))
    except (ValueError, dns.exception.DNSException):
        return []
    errors = []
    for option in message.options:
        if isinstance(option, dns.edns.EDEOption):
            code = int(option.code)
            errors.append((f"{code} {EXTENDED_ERRORS.get(code, 'Unknown')}", _clean_text(option.text)))
    return errors


def _record_value(answer, attribute):
    value = getattr(answer, attribute, None)
    if isinstance(value, list):
        value = " ".join(str(part) for part in value)
    if not value:
        return None
    return str(value).rstrip(".")


def _is_public(address):
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return True


def queried_domain(metadata):
    """Return the name every probe asked for, or None when it varies.

    With macros RIPE Atlas builds a different name for each probe, such as
    $p$t.example.com, so there is no single queried domain.
    """
    argument = (metadata or {}).get("query_argument") or ""
    if not argument or metadata.get("use_macros") or "$" in argument:
        return None
    return argument.rstrip(".")


def _counts(counter):
    return [f"{label}: {count}" for label, count in counter.most_common()]


def _plural(count, word):
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _anomalies(non_public, outcomes, authoritative_public, query_type):
    """Describe the signs that a resolver may have altered the answer.

    They are clues for the analyst, not verdicts: RFC 8914 errors are rarely
    sent when a resolver blocks a name, so tampering mostly shows in the
    answers themselves.
    """
    anomalies = []
    for address, count in non_public.most_common():
        anomalies.append(f"Non-public address in answers: {address} ({_plural(count, 'response')})")
    # Names without an address of the queried type are normal when every
    # resolver says so; a split between resolvers is what stands out.
    if query_type in ADDRESS_TYPES and outcomes["addresses"] and (outcomes["NXDOMAIN"] or outcomes["no records"]):
        parts = [f"{_plural(outcomes['addresses'], 'response')} with addresses"]
        if outcomes["NXDOMAIN"]:
            parts.append(f"{outcomes['NXDOMAIN']} with NXDOMAIN")
        if outcomes["no records"]:
            parts.append(f"{outcomes['no records']} with no records")
        anomalies.append("Resolvers disagree: " + ", ".join(parts))
    for resolver, probes in sorted(authoritative_public.items()):
        probe_list = ", ".join(str(probe) for probe in sorted(probes))
        anomalies.append(
            f"Authoritative answer from public resolver {resolver}"
            f" ({'probe' if len(probes) == 1 else 'probes'} {probe_list})"
        )
    return anomalies


def summarize_dns(raw_results, metadata=None):
    """Summarize a DNS measurement across all probes and their resolvers.

    A probe using its own resolvers queries each of them, so a result may hold
    several responses: response codes are counted per response, and a probe
    reached its target when at least one resolver answered.
    """
    metadata = metadata or {}
    response_codes = Counter()
    extended = Counter()
    extended_texts = Counter()
    records = defaultdict(set)
    observed_ips = set()
    response_times = []
    non_public = Counter()
    outcomes = Counter()
    authoritative_public = defaultdict(set)
    reached = 0
    responses_received = 0

    for raw in raw_results:
        parsed = Result.get(raw, on_error=Result.ACTION_IGNORE, on_malformation=Result.ACTION_IGNORE)
        responses = getattr(parsed, "responses", None) or []
        if not responses:
            response_codes[_error_label(raw.get("error"))] += 1
            continue
        answered = False
        for response in responses:
            if response.abuf is None:
                if response.is_malformed:
                    response_codes["MALFORMED"] += 1
                else:
                    response_codes[_error_label((response.raw_data or {}).get("error"))] += 1
                continue
            answered = True
            responses_received += 1
            header = response.abuf.header
            response_codes[header.return_code] += 1
            if response.response_time is not None:
                response_times.append(response.response_time)
            if header.aa and response.destination_address in PUBLIC_RESOLVERS:
                authoritative_public[response.destination_address].add(raw.get("prb_id"))

            addresses = 0
            for answer in response.abuf.answers:
                if answer.type not in RECORDS:
                    continue
                relation, attribute = RECORDS[answer.type]
                value = _record_value(answer, attribute)
                if value is None:
                    continue
                records[relation].add(value)
                if answer.type in ADDRESS_TYPES:
                    addresses += 1
                    observed_ips.add(value)
                    if not _is_public(value):
                        non_public[value] += 1
            if header.return_code in ANSWER_CODES:
                if addresses:
                    outcomes["addresses"] += 1
                elif header.return_code == "NXDOMAIN":
                    outcomes["NXDOMAIN"] += 1
                else:
                    outcomes["no records"] += 1

            for label, text in extended_errors(_abuf(response)):
                extended[label] += 1
                if text:
                    extended_texts[f"{label}: {text}"] += 1
        reached += answered

    summary = {
        "results_received": len(raw_results),
        "probes_reached_target": reached,
        "responses_received": responses_received,
        "observed_ips": sorted(observed_ips),
        "response_codes": _counts(response_codes),
        "extended_dns_errors": _counts(extended),
        "extended_dns_error_texts": [
            f"{text} ({count})" for text, count in extended_texts.most_common(EXTRA_TEXT_MAX_VALUES)
        ],
        "dns_anomalies": _anomalies(non_public, outcomes, authoritative_public, metadata.get("query_type")),
        "records": {relation: sorted(values) for relation, values in records.items()},
        "queried_domain": queried_domain(metadata),
    }
    if response_times:
        summary["rtt_min"] = round(min(response_times), RTT_DECIMALS)
        summary["rtt_median"] = round(statistics.median(response_times), RTT_DECIMALS)
        summary["rtt_max"] = round(max(response_times), RTT_DECIMALS)
    return summary
