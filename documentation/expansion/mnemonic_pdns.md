# mnemonic PassiveDNS

**Topics** [DNS and passive DNS](../mkdocs/topics.md#dns-and-passive-dns)

Expand a domain, hostname or IP address with historical DNS records from the
[mnemonic PassiveDNS REST API](https://docs.mnemonic.no/service-integration-guides/passivedns/docs/public/01-public_api.html).
Records become `passive-dns` objects linked to the source attribute. The
module preserves the query, answer, record type, count, TTL range, flags and
TLP when supplied. New attributes have `to_ids=false`.

Provider `firstSeenTimestamp` and `lastSeenTimestamp` values are Unix
milliseconds. They populate the native UTC `first_seen` and `last_seen`
fields and the template's observation-time relations. A provider timestamp of
zero indicates unavailable observation data and leaves the field unset.

| Setting | Default | Meaning |
| --- | --- | --- |
| `apikey` | unset | Optional Argus API key for the authorized private dataset. Public lookup requires no key. |
| `max_results` | `25` | Limits a single lookup to 1–100 aggregate records. |

Run `pytest tests/test_mnemonic_pdns.py` for mocked public and private lookups,
including date conversion, TLP, empty results and errors.
