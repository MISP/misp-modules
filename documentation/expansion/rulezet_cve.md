# Rulezet CVE Rule Lookup

**Topics** [Detection rules and queries](../mkdocs/topics.md#detection-rules-and-queries), [Vulnerabilities and advisories](../mkdocs/topics.md#vulnerabilities-and-advisories)

Enable the `rulezet_cve` expansion in MISP. Open an event and run
**Rulezet CVE Rule Lookup** on a `vulnerability` attribute containing one CVE.
In **Enrichment Results**, select the returned rules and metadata you want
to add to the event.

The module uses Rulezet's public `search_rules_by_cve` endpoint. It imports
exact CVE matches in Sigma, Suricata, Wazuh, and YARA formats using the
corresponding MISP object templates. Each rule links to the source CVE and
its Rulezet page. A linked `rulezet-metadata` object records the original
rule UUID, format, and provider metadata, including attribution and license
when supplied. Enrichment fields have `to_ids` disabled.

On the rule object and its rule-content attribute, `first_seen` is the
creation time on Rulezet and `last_seen` is the most recent modification
time. Both are recorded in UTC. The metadata object also records the
provider dates when available.

The default limit is 10 unique rules. Set `max_rules` to an integer from
1 to 50. Use `formats` to select comma-separated rule formats, such as
`sigma,yara`. The coverage annotation records the number of records
returned and the number of unique rules included.

[Rulezet API reference](https://rulezet.org/api/)
