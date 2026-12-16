# Microsoft Graph Threat Intelligence

**Topics** [Network infrastructure](../mkdocs/topics.md#network-infrastructure), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Use a [Microsoft Graph threat intelligence license and access token](https://learn.microsoft.com/graph/api/resources/security-threatintelligence-overview)
with `ThreatIntelligence.Read.All`. Provide `token` directly or supply
`tenant_id`, `client_id` and `client_secret` for the Microsoft identity
platform's client credentials flow.

Expand a domain, hostname or IP address. Domain attributes default to
`passiveDns` and IP attributes to `passiveDnsReverse`. Other supported
modes are `reputation`, `whois`, `components`, `cookies`, `trackers`,
`hostPairs`, `childHostPairs`, `parentHostPairs` and `sslCertificates`.
WHOIS takes a domain or hostname. `max_results` accepts 1–100 and defaults
to 25. This bounds the number of records taken from the first Graph page.

Forward `passiveDns` requests use the required [Graph record type filter](https://learn.microsoft.com/en-us/graph/api/security-host-list-passivedns?view=graph-rest-1.0#supported-properties-with-filter).
The default is `A`. Set `record_type` to query another type, such as `AAAA`
or `CNAME`.

Passive DNS, WHOIS and TLS certificates use dedicated MISP templates.
Other host observations use linked annotations. Graph's explicit
`firstSeenDateTime` and `lastSeenDateTime` map to native MISP fields.
Registration dates, collection times and certificate validity are distinct
provider fields.
