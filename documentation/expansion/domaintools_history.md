# DomainTools History

**Topics** [Domains and WHOIS](../mkdocs/topics.md#domains-and-whois)

Use a DomainTools Enterprise API key entitled to the history endpoints.
Set `api_key` and expand a domain or hostname. Set `username` to sign
requests with HMAC-SHA256 for a legacy Enterprise account. The default `whois` mode
reads the [WHOIS History API](https://docs.domaintools.com/api/lookups/whois-history/).
The `hosting` mode reads
[Hosting History](https://docs.domaintools.com/api/lookups/hosting-history/).

WHOIS lookups query the registered domain of the input. Snapshots use the
`whois` template, keep the registration dates and archived record, and link
to the original input attribute. Hosting history yields `domain-ip` objects for
observed addresses and annotations for inactive or nameserver transitions.
An archive or change date marks a single observation. Hosting change
annotations preserve the previous and new values.

`max_results` accepts 1–100 per returned collection and defaults to 25.
