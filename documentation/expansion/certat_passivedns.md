# CERT.at Passive DNS

**Topics** [DNS and passive DNS](../mkdocs/topics.md#dns-and-passive-dns)

Use this module from a network authorized by CERT.at to query its passive
DNS WHOIS service at `pdns.cert.at:43`. Access is restricted to eligible
CERT teams. The module uses the same service as the
[Cortex CERTatPassiveDNS analyzer](https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/analyzers/CERTatPassiveDNS).

Expand a domain, hostname or IPv4 or IPv6 address. The response fields follow
the format shown in the [CERT.at service presentation](https://2014.peeringdays.eu/media/document/passive_dns_otmar_lendl.pdf#page=6). Matching records become
linked `passive-dns` objects. CERT.at's `seen-first` and `seen-last` fields
supply the object observation dates. For an IP lookup, the module includes
address records that identify the queried IP and a DNS owner. The
`limit` setting accepts 1–100 and defaults to 100.
