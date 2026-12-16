# Robtex

**Topics** [DNS and passive DNS](../mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Query the [Robtex API](https://freeapi.robtex.com/api/) for a domain, hostname
or IP address. Domain and hostname attributes default to forward passive DNS.
IP attributes default to reverse passive DNS. Set `mode` to `ip_info` for
network, ASN, geolocation and active and passive DNS associations about an IP.

Passive DNS rows become `passive-dns` objects. IP information uses `asn`,
`annotation` and `domain-ip` objects. Each object links back to the source
attribute. Observation windows use the passive DNS record's first and last
timestamps. An individual IP information DNS record with one timestamp is
represented as a single dated observation. Network and geolocation details
have no observation dates in the provider response.

`max_results` limits the number of DNS records to 25 by default and accepts
values from 1 to 100. The original source attribute is kept on an empty
result. Lookups send the attribute value to Robtex.
