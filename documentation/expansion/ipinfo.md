# IPInfo.io Lookup

**Topics** [Geolocation and mapping](../mkdocs/topics.md#geolocation-and-mapping), [Network infrastructure](../mkdocs/topics.md#network-infrastructure), [Routing and ASN](../mkdocs/topics.md#routing-and-asn)

Choose `api=hosted_domains` to query the dedicated
[Hosted Domains API](https://ipinfo.io/developers/hosted-domains) for the
source IP address. This mode requires a `token` with Hosted Domains access.
It returns a `domain-ip` object and an annotation with the requested page,
number of unique domains imported, and provider total. Set the zero-based
`page` (default 0, range 0–999) and `limit` (default 100, range 1–1,000) to
control the result page. The response supplies domains without historical
observation dates.

`api=legacy` (the default), `lite` and `lookup` retain their existing IP
details behavior. Each lookup calls only the selected endpoint.

Run `pytest tests/test_ipinfo.py` for mocked API tests.
