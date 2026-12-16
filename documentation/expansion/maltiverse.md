# Maltiverse Lookup

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Look up IP addresses, domains, hostnames, URLs and sample hashes in
[Maltiverse](https://github.com/maltiverse/python-maltiverse). `apikey` is an
optional bearer token for entitled access. URL lookups send the SHA-256
checksum of the exact URL string, matching the Maltiverse SDK.

The module preserves the provider classification in an annotation and links
DNS history as `domain-ip` objects. Source listings become separate
annotations. Their reported first and last sightings populate the matching
observation fields. A DNS observation contributes its timestamp to the bounds
for that exact hostname/address pair. Catalog creation and update timestamps
remain metadata. The module does not download binaries.

`max_results` defaults to 25 and accepts 1–100 records from each of the
source observation and DNS resolution collections. The provider totals appear
in the annotation when those collections are truncated.

Run `pytest tests/test_maltiverse.py` to test the mapped objects and lookups.
