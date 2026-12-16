# Netlas Enrichment

**Topics** [Certificates and keys](../mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](../mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Enable the `netlas` expansion module and set `api_key` to a Netlas API key.
`max_results` accepts 1–20 and defaults to 10. Run the module on an existing
IP, domain, hostname, or X.509 SHA-256, SHA-1, or MD5 fingerprint attribute.

The module sends exact searches to the relevant collections. IPv4 and hostname searches
use Responses Search for service and TLS observations and Domains Search
for DNS observations. IPv6 uses DNS only, since Netlas does not scan IPv6.
IP DNS searches keep only A or AAAA records matching the input. Fingerprint
searches use Responses Search and Certificates Search to retrieve observed
endpoints and the certificate record. Each lookup requests one page per
collection from Netlas's default indices.

Results use built-in MISP object templates:

- `ip-port` contains an observed endpoint. When available, it records the scan
  date and index timestamp as distinct observations.
- `dns-record` contains A, AAAA, CNAME, MX, or NS answers.
- `x509` contains selected certificate fields and links from services that
  presented the certificate.
- `annotation` records lookup coverage, limits, and collection errors.

The cap applies to service objects, DNS answers across DNS objects, and
certificate objects, and also bounds DNS names per certificate. Every
object references the original attribute. New object attributes have
`to_ids` disabled.

## Coverage alongside other MISP expansions

| Existing MISP module | Where Netlas adds coverage |
| --- | --- |
| Shodan and Shodan InternetDB | Service observations overlap. Netlas adds hostname and certificate lookups, plus DNS Registry answers. |
| Censys Enrich and Censys Enrichment APIs | Service and certificate metadata overlap. Netlas adds a DNS Registry lookup and can link service observations to the matching certificate. |
| ZoomEye | Exact IP and hostname service lookups and SHA-1 certificate searches overlap. Netlas also accepts SHA-256 and MD5 certificates and returns native DNS and certificate objects. |
| ONYPHE Full Lookup | Service and certificate observations overlap. Netlas adds a second provider for those observations and a separate DNS Registry query. |

To measure the added coverage, run it alongside the modules you already use
on the same recent IPs, hostnames, and fingerprints. Compare unique
IP/port/protocol tuples, DNS answers, and fingerprint-to-service links, and
use the source timestamps to distinguish newer observations from duplicates.

[Netlas API reference](https://docs.netlas.io/api-reference/) ·
[Netlas scanning coverage](https://docs.netlas.io/knowledge-base/scanning-technology/) ·
[Response fields](https://docs.netlas.io/knowledge-base/field-reference/responses/) ·
[DNS Registry fields](https://docs.netlas.io/knowledge-base/field-reference/domains/) ·
[Certificate fields](https://docs.netlas.io/knowledge-base/field-reference/certs/)
