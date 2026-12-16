# DomainTools Reverse Lookups

**Topics** [Domains and WHOIS](../mkdocs/topics.md#domains-and-whois)

Configure an Enterprise `api_key` for the
[DomainTools Lookups API](https://docs.domaintools.com/api/lookups/). Add
the account `username` to sign requests with HMAC-SHA256.

- `reverse_ip` uses Reverse IP for a domain and Host Domains for an IP
  address. The results are linked `domain-ip` objects.
- `reverse_nameserver` returns the domains in the provider's primary and
  secondary nameserver lists with their relationship descriptions.
- `reverse_ip_whois` returns a linked `whois` object for the network range
  containing the queried address. Its archived record date is a single
  observation of the WHOIS record.
- `reverse_whois_quote` sends one WHOIS registrant term and returns match
  counts and any retail quote as an annotation. Use `scope` to choose
  `current` or `historic`.

The default mode is `reverse_ip` for a domain, hostname or IP address and
`reverse_whois_quote` for a registrant attribute. `max_results` accepts
1–100 and bounds the total reverse IP or nameserver results. Those result
lists do not supply DNS observation dates.
